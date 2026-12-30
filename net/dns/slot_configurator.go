// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/util/dnsname"
)

// resolvedDir is where systemd-resolved writes files for other programs.
const resolvedDir = "/run/systemd/resolve"

func init() {
	optNewSlotResolved.Set(newSlotResolved)
}

// slotResolved is the [OSConfigurator] of an extra tailnet slot.
type slotResolved struct {
	SlotConfiguratorOpts
	ifIndex int32

	ctx     context.Context
	cancel  context.CancelFunc
	inotify *os.File      // or nil
	changed chan struct{} // has a value when there's something to check
	running sync.WaitGroup

	mu        sync.Mutex
	closed    bool
	conn      *dbus.Conn // or nil
	servers   []netip.Addr
	domains   []resolvedLinkDomain
	links     []LinkDomain // what OnLinkDomains got
	knowLinks bool
}

func newSlotResolved(opts SlotConfiguratorOpts) (OSConfigurator, error) {
	iface, err := net.InterfaceByName(opts.Interface)
	if err != nil {
		return nil, err
	}
	c := &slotResolved{
		SlotConfiguratorOpts: opts,
		ifIndex:              int32(iface.Index),
		changed:              make(chan struct{}, 1),
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK); err != nil {
		// The host allows only so many. The regular checks have to do.
		c.Logf("not watching %s: %v", resolvedDir, err)
		c.checkSoon()
	} else {
		c.inotify = os.NewFile(uintptr(fd), "inotify")
		c.running.Go(c.watchFiles)
	}
	c.running.Go(c.run)
	return c, nil
}

// SupportsSplitDNS implements [OSConfigurator].
func (c *slotResolved) SupportsSplitDNS() bool { return true }

// GetBaseConfig implements [OSConfigurator].
func (c *slotResolved) GetBaseConfig() (OSConfig, error) {
	return OSConfig{}, ErrGetBaseConfigNotSupported
}

// SetDNS implements [OSConfigurator].
func (c *slotResolved) SetDNS(cfg OSConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.servers, c.domains = nil, nil
	if len(cfg.Nameservers) > 0 && (len(cfg.MatchDomains) == 0 || slices.Contains(cfg.MatchDomains, ".")) {
		c.Logf("[unexpected] ignoring DNS settings that take over all names: %+v", cfg)
		cfg = OSConfig{}
	}
	if len(cfg.Nameservers) > 0 {
		// One is enough, because tailscaled is the server. With both an IPv4
		// and an IPv6 address, lookups that it can't answer take twice as long.
		c.servers = []netip.Addr{c.Slot.ToHost(cfg.Nameservers[0])}
		for _, name := range cfg.SearchDomains {
			c.domains = append(c.domains, resolvedLinkDomain{name.WithoutTrailingDot(), false})
		}
		for _, name := range cfg.MatchDomains {
			if !slices.Contains(cfg.SearchDomains, name) {
				c.domains = append(c.domains, resolvedLinkDomain{name.WithoutTrailingDot(), true})
			}
		}
		slices.SortFunc(c.domains, compareLinkDomains)
	}
	c.reconcileLocked()
	return nil
}

func compareLinkDomains(a, b resolvedLinkDomain) int {
	return cmp.Compare(a.Domain, b.Domain)
}

// Close implements [OSConfigurator].
func (c *slotResolved) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.servers, c.domains = nil, nil
	err := c.applyLocked()
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.inotify.Close()
	c.running.Wait()
	if errors.Is(err, errResolvedNotUsed) {
		return nil
	}
	return err
}

// checkSoon makes run look at systemd-resolved's settings.
func (c *slotResolved) checkSoon() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

const (
	slotDNSRetryDelay = 5 * time.Second
	slotDNSCheckDelay = 30 * time.Second // for changes that watchFiles misses
)

// watchFiles calls checkSoon when systemd-resolved may have new settings. It has
// no D-Bus signal for that, but with each change it creates files, even if those
// stay the same.
func (c *slotResolved) watchFiles() {
	conn, err := c.inotify.SyscallConn()
	if err != nil {
		c.Logf("watching %s: %v", resolvedDir, err)
		return
	}
	buf := make([]byte, 4096)
	for {
		// The directory can be a new one after systemd-resolved starts again. If
		// it isn't, this changes nothing.
		var addErr error
		if err := conn.Control(func(fd uintptr) {
			_, addErr = unix.InotifyAddWatch(int(fd), resolvedDir, unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_DELETE_SELF|unix.IN_ONLYDIR)
		}); err != nil {
			return // closed
		}
		c.checkSoon()
		if addErr != nil {
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(slotDNSRetryDelay):
			}
			continue
		}
		if _, err := c.inotify.Read(buf); err != nil {
			return
		}
	}
}

// run keeps the settings for the slot's interface as they should be, and follows
// those of other interfaces.
func (c *slotResolved) run() {
	delay := slotDNSRetryDelay
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.changed:
		case <-time.After(delay):
		}

		start := time.Now()
		if links, ok := c.newLinks(); ok {
			c.OnLinkDomains(links)
		}
		c.mu.Lock()
		if c.reconcileLocked() == nil {
			delay = slotDNSCheckDelay
		} else {
			delay = slotDNSRetryDelay
		}
		c.mu.Unlock()

		// Don't take up a CPU when settings change all the time.
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(max(20*time.Millisecond, 10*time.Since(start))):
		}
	}
}

// newLinks returns the domains of other interfaces if they have changed.
func (c *slotResolved) newLinks() (_ []LinkDomain, changed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.readResolved()
	if err != nil || c.knowLinks && slices.Equal(c.links, st.links) {
		return nil, false
	}
	c.links, c.knowLinks = st.links, true
	return slices.Clone(st.links), true
}

// reconcileLocked makes systemd-resolved's settings for the slot's interface what
// they should be, whatever they are now, and updates the warning about that. c.mu
// must be held.
func (c *slotResolved) reconcileLocked() error {
	if c.closed {
		return nil
	}
	err := c.applyLocked()
	switch {
	case errors.Is(err, errLinksChanged):
		c.checkSoon()
	case err == nil || len(c.servers) == 0:
		c.Health.SetHealthy(slotDNSWarnable)
	default:
		c.Health.SetUnhealthy(slotDNSWarnable, health.Args{health.ArgError: err.Error()})
	}
	return err
}

var (
	errResolvedNotUsed = errors.New("this host's programs don't use systemd-resolved")
	errLinksChanged    = errors.New("another interface's DNS domains have changed")
)

func (c *slotResolved) applyLocked() error {
	st, err := c.readResolved()
	if notUsed := checkResolvedUsed(); notUsed != nil {
		if err == nil {
			c.revert(st) // The host may have used it until now.
		}
		return fmt.Errorf("%w: %w", errResolvedNotUsed, notUsed)
	}
	if err != nil {
		return fmt.Errorf("systemd-resolved doesn't answer: %w", err)
	}
	if len(c.servers) == 0 {
		return c.revert(st)
	}
	if !slices.Equal(c.links, st.links) {
		return errLinksChanged
	}
	if slices.Equal(c.servers, st.servers) && slices.Equal(c.domains, st.domains) {
		return nil
	}

	var servers []resolvedLinkNameserver
	for _, ip := range c.servers {
		family := int32(unix.AF_INET)
		if ip.Is6() {
			family = unix.AF_INET6
		}
		servers = append(servers, resolvedLinkNameserver{family, ip.AsSlice()})
	}
	// While the interface has a server but no domains, it would get lookups for
	// other names. So the server comes last, and goes first if there's a problem.
	// Without a server, the other settings do nothing.
	err = c.call("SetLinkDNS", c.ifIndex, []resolvedLinkNameserver{})
	for _, s := range []struct {
		method string
		value  any
	}{
		{"SetLinkDefaultRoute", false},
		{"SetLinkLLMNR", "no"},
		{"SetLinkMulticastDNS", "no"},
		{"SetLinkDNSSEC", "no"}, // tailscaled changes addresses
		{"SetLinkDNSOverTLS", "no"},
		{"SetLinkDomains", c.domains},
		{"SetLinkDNS", servers},
	} {
		if err == nil {
			err = c.call(s.method, c.ifIndex, s.value)
		}
	}
	if dbusErr, ok := errors.AsType[dbus.Error](err); ok && dbusErr.Name == "org.freedesktop.resolve1.LinkBusy" {
		return fmt.Errorf("systemd-networkd manages %s, so systemd-resolved doesn't take its settings from Tailscale", c.Interface)
	}
	if err != nil {
		if st, err := c.readResolved(); err == nil {
			c.revert(st)
		}
		return fmt.Errorf("systemd-resolved refused the settings for %s: %w", c.Interface, err)
	}
	return nil
}

// revert removes systemd-resolved's settings for the slot's interface, of which st
// has the current ones. If there are none, it does nothing: systemd-resolved would
// write its files again, and watchFiles would have us come back here at once.
func (c *slotResolved) revert(st resolvedState) error {
	if len(st.servers) == 0 && len(st.domains) == 0 {
		return nil
	}
	return c.call("RevertLink", c.ifIndex)
}

// checkResolvedUsed returns an error if this host's programs don't have
// systemd-resolved look up names for them.
func checkResolvedUsed() error {
	// This file is for programs that ask systemd-resolved's DNS servers
	// directly. They would send the slot lookups for any name. Even if glibc
	// asks systemd-resolved, other programs may not.
	if path, err := filepath.EvalSymlinks(resolvConf); err == nil && path == resolvedDir+"/resolv.conf" {
		return fmt.Errorf("%s is %s", resolvConf, path)
	}
	fs := directFS{}
	bs, err := fs.ReadFile(resolvConf)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return resolvedIsActuallyResolver(func(string, ...any) {}, newOSConfigEnv{fs: fs}, func(string, string) {}, bs)
}

// connect returns a connection to the system's message bus. Unlike with
// [dbus.SystemBus], this has a time limit.
func (c *slotResolved) connect() (*dbus.Conn, error) {
	if c.conn != nil && c.conn.Connected() {
		return c.conn, nil
	}
	ctx, cancel := context.WithCancel(c.ctx)
	timeout := time.AfterFunc(reconfigTimeout, cancel)
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if !timeout.Stop() && err == nil {
		err = context.DeadlineExceeded
	}
	if err != nil {
		cancel()
		return nil, err
	}
	c.conn = conn // which ends with c.ctx
	return conn, nil
}

// call calls one of systemd-resolved's methods. If that isn't running, this
// doesn't start it.
func (c *slotResolved) call(method string, args ...any) error {
	ctx, cancel := context.WithTimeout(c.ctx, reconfigTimeout)
	defer cancel()
	conn, err := c.connect()
	if err != nil {
		return err
	}
	return conn.Object(dbusResolvedObject, dbusResolvedPath).
		CallWithContext(ctx, dbusResolvedInterface+"."+method, dbus.FlagNoAutoStart, args...).Err
}

// resolvedState is a part of systemd-resolved's settings.
type resolvedState struct {
	// For the slot's interface.
	servers []netip.Addr
	domains []resolvedLinkDomain // sorted
	// For others.
	links []LinkDomain // sorted
}

func (c *slotResolved) readResolved() (st resolvedState, err error) {
	ctx, cancel := context.WithTimeout(c.ctx, reconfigTimeout)
	defer cancel()
	conn, err := c.connect()
	if err != nil {
		return st, err
	}
	get := func(property string, dst any) error {
		var v dbus.Variant
		if err := conn.Object(dbusResolvedObject, dbusResolvedPath).
			CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, dbusResolvedInterface, property).
			Store(&v); err != nil {
			return err
		}
		return dbus.Store([]any{v.Value()}, dst)
	}
	var servers []resolvedGlobalNameserver
	var domains []resolvedGlobalDomain
	if err := errors.Join(get("DNS", &servers), get("Domains", &domains)); err != nil {
		return st, err
	}
	for _, s := range servers {
		if ip, ok := netip.AddrFromSlice(s.Address); ok && s.IfIndex == c.ifIndex {
			st.servers = append(st.servers, ip)
		}
	}
	for _, d := range domains {
		if d.IfIndex == c.ifIndex {
			st.domains = append(st.domains, resolvedLinkDomain{d.Domain, d.RoutingOnly})
			continue
		}
		name, err := dnsname.ToFQDN(strings.ToLower(d.Domain))
		if err != nil {
			continue
		}
		link := LinkDomain{Domain: name}
		if d.IfIndex != 0 {
			if link.Interface, err = slotLinkName(int(d.IfIndex)); err != nil {
				continue // It's gone.
			}
		}
		st.links = append(st.links, link)
	}
	slices.SortFunc(st.domains, compareLinkDomains)
	slices.SortFunc(st.links, func(a, b LinkDomain) int {
		return cmp.Or(cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.Domain, b.Domain))
	})
	return st, nil
}
