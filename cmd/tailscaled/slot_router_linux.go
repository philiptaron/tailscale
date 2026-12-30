// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
	"tailscale.com/util/mak"
	"tailscale.com/util/set"
	"tailscale.com/wgengine/router"
)

// slotRouter is the [router.Router] of an extra slot. It gives the slot's
// interface an address, and gets traffic for the slot there with policy rules
// and a routing table of its own. It leaves the host's firewall and sysctls
// alone.
type slotRouter struct {
	logf   logger.Logf
	health *health.Tracker
	slot   tsaddr.Slot
	dev    *tstun.SlotDevice
	ifName string
	ifIdx  int
	events *netlink.Conn // set by Up
	files  *os.File      // an inotify instance, set by Up; can be nil

	changed  chan struct{} // has a value when there's something to check
	done     chan struct{} // closed by Close
	watching sync.WaitGroup

	mu       sync.Mutex
	closed   bool
	ip4, ip6 netip.Addr // this host's, in the tailnet; can be invalid
	accepted []netip.Prefix
	refused  map[netip.Prefix]string           // and why
	hidden   map[uint8]map[netip.Prefix]string // accepted, but not used, and why; by address family
}

func newSlotRouter(s tsaddr.Slot, opts router.NewOpts) (*slotRouter, error) {
	dev, ok := opts.Tun.(*tstun.SlotDevice)
	if !ok {
		return nil, fmt.Errorf("unexpected device %T", opts.Tun)
	}
	name, err := dev.Name()
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return &slotRouter{
		logf:    opts.Logf,
		health:  opts.Health,
		slot:    s,
		dev:     dev,
		ifName:  name,
		ifIdx:   iface.Index,
		changed: make(chan struct{}, 1),
		done:    make(chan struct{}),
		hidden:  map[uint8]map[netip.Prefix]string{},
	}, nil
}

// Up implements [router.Router].
func (r *slotRouter) Up() error {
	// Start with nothing, whatever ran before.
	if err := removeSlotPolicy(r.slot); err != nil {
		return err
	}
	group := func(n int) uint32 { return 1 << (n - 1) }
	// An address comes with a route, and an interface that goes down takes its
	// routes along, so this covers those, too.
	events, err := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{
		Groups: group(unix.RTNLGRP_IPV4_ROUTE) | group(unix.RTNLGRP_IPV6_ROUTE) |
			group(unix.RTNLGRP_IPV4_RULE) | group(unix.RTNLGRP_IPV6_RULE),
	})
	if err != nil {
		return err
	}
	r.events = events
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := errors.Join(r.setLink(true), r.reconcileLocked()); err != nil {
		events.Close()
		return errors.Join(err, removeSlotPolicy(r.slot))
	}
	r.watching.Go(r.listen)
	r.watching.Go(r.watch)
	if fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK); err != nil {
		r.logf("not watching the host's DNS servers: %v", err)
	} else {
		r.files = os.NewFile(uintptr(fd), "inotify")
		r.watching.Go(func() { watchHostDNS(r.files, r.checkSoon) })
	}
	return nil
}

// Set implements [router.Router]. Of the configuration, it only uses this host's
// addresses and the subnet routes. An extra slot can't use an exit node, or
// advertise anything, whatever its settings say.
func (r *slotRouter) Set(cfg *router.Config) error {
	if cfg == nil {
		cfg = new(router.Config)
	}
	var ip4, ip6 netip.Addr
	for _, p := range cfg.LocalAddrs {
		ip := p.Addr()
		switch {
		case !tsaddr.IsTailscaleIP(ip) || ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6():
			r.logf("ignoring the address %v, which isn't one for a device in a tailnet", ip)
		case ip.Is4() && !ip4.IsValid():
			ip4 = ip
		case ip.Is6() && !ip6.IsValid():
			ip6 = ip
		default:
			r.logf("ignoring the address %v, because there can be only one for each IP version", ip)
		}
	}
	var accepted []netip.Prefix
	refused := map[netip.Prefix]string{}
	for _, p := range cfg.Routes {
		p = p.Masked()
		if inTailnetRange(p) {
			continue
		}
		if why := whyRefuseRoute(p); why != "" {
			refused[p] = why
		} else {
			accepted = append(accepted, p)
		}
	}
	slices.SortFunc(accepted, netip.Prefix.Compare)
	accepted = slices.Compact(accepted)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("the router is closed")
	}
	logList(r.logf, "accepted routes", newIn(accepted, r.accepted))
	logList(r.logf, "no longer has routes", newIn(r.accepted, accepted))
	logList(r.logf, "refused routes", newReasons(refused, r.refused, netip.Prefix.Compare))
	r.ip4, r.ip6 = ip4, ip6
	r.accepted, r.refused = accepted, refused
	r.dev.SetAddrs(ip4, ip6)
	err := r.reconcileLocked()
	if err != nil {
		r.checkSoon() // The engine doesn't try again.
	}
	return err
}

// newIn returns the values in list that aren't in old, as strings.
func newIn[T comparable](list, old []T) (ret []string) {
	isOld := set.SetOf(old)
	for _, v := range list {
		if !isOld.Contains(v) {
			ret = append(ret, fmt.Sprint(v))
		}
	}
	return ret
}

// newReasons returns the keys and values of why that aren't in old, as strings.
func newReasons[K comparable](why, old map[K]string, compare func(a, b K) int) (ret []string) {
	for _, k := range slices.SortedFunc(maps.Keys(why), compare) {
		if old[k] != why[k] {
			ret = append(ret, fmt.Sprintf("%v (%s)", k, why[k]))
		}
	}
	return ret
}

// These are how many settings of the same kind "tailscale status" and the log
// list. A tailnet can have thousands of routes, and send others all the time.
const (
	maxInStatus = 20
	maxInLog    = 1000
)

// listed joins the values, up to the given number of them.
func listed(values []string, most int) string {
	if n := len(values) - most; n > 0 {
		return fmt.Sprintf("%s, and %d more", strings.Join(values[:most], ", "), n)
	}
	return strings.Join(values, ", ")
}

// logList logs the values, if there are any, in one line. What they are is part
// of the format, because tailscaled drops lines when many have the same one.
func logList(logf logger.Logf, what string, values []string) {
	if len(values) > 0 {
		logf(what+": %s", listed(values, maxInLog))
	}
}

// Close implements [router.Router]. It removes all that the slot installed.
func (r *slotRouter) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.done)
	r.dev.SetAddrs(netip.Addr{}, netip.Addr{})
	if r.events != nil {
		r.events.Close()
	}
	if r.files != nil {
		r.files.Close()
	}
	err := removeSlotPolicy(r.slot)
	// The interface usually goes away with tailscaled, but it can be a
	// persistent one.
	if conn, dialErr := dialRTNL(); dialErr != nil {
		err = errors.Join(err, dialErr)
	} else {
		for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
			err = errors.Join(err, r.setAddr(conn, family, netip.Addr{}))
		}
		conn.Close()
	}
	err = errors.Join(err, r.setLink(false))
	r.mu.Unlock()
	r.watching.Wait()
	return err
}

// hasRoute reports whether the slot has accepted a subnet route for ip.
func (r *slotRouter) hasRoute(ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.accepted, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// isSelf reports whether ip is this host's address in the tailnet.
func (r *slotRouter) isSelf(ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ip.IsValid() && (ip == r.ip4 || ip == r.ip6)
}

// checkSoon makes watch look at the host's configuration.
func (r *slotRouter) checkSoon() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// listen calls checkSoon when something on the host changes.
func (r *slotRouter) listen() {
	for {
		_, err := r.events.Receive()
		select {
		case <-r.done:
			return
		default:
		}
		// What changed doesn't matter. An error usually means that there were
		// too many changes, and some were dropped.
		r.checkSoon()
		if err != nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// slotRetryDelay is how long to wait after an error before trying again.
const slotRetryDelay = 5 * time.Second

// watch keeps the slot's part of the host's network configuration as it should
// be. That has to follow the host's own routes. And other programs sometimes
// delete what they don't know.
func (r *slotRouter) watch() {
	var retry <-chan time.Time
	for {
		select {
		case <-r.done:
			return
		case <-r.changed:
		case <-retry:
		}

		start := time.Now()
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		err := r.reconcileLocked()
		r.mu.Unlock()
		if err != nil {
			if retry == nil {
				r.logf("restoring the slot's addresses, routes and rules: %v", err)
			}
			retry = time.After(slotRetryDelay)
		} else {
			retry = nil
		}
		if err != nil || r.health.RouterHealth() != nil {
			r.health.SetRouterHealth(err)
		}

		// Don't take up a CPU when routes change all the time.
		select {
		case <-r.done:
			return
		case <-time.After(max(20*time.Millisecond, 10*time.Since(start))):
		}
	}
}

// reconcileLocked makes the slot's addresses, routes and policy rules what they
// should be, whatever they are now. After an error, some traffic for the tailnet
// may not get there, but no other traffic does. r.mu must be held.
func (r *slotRouter) reconcileLocked() error {
	conn, err := dialRTNL()
	if err != nil {
		return err
	}
	defer conn.Close()
	err = errors.Join(
		r.reconcileFamily(conn, unix.AF_INET),
		r.reconcileFamily(conn, unix.AF_INET6),
	)
	r.reportUnusedLocked()
	return err
}

// unusedRoutes makes "tailscale status" list the subnet routes that an extra slot
// doesn't use.
var unusedRoutes = health.Register(&health.Warnable{
	Code:     "slot-unused-routes",
	Title:    "Some subnet routes aren't used",
	Severity: health.SeverityLow,
	Text: func(args health.Args) string {
		return "This tailnet's subnet routes that aren't used: " + args[unusedArg]
	},
})

// reportUnusedLocked updates unusedRoutes. r.mu must be held.
func (r *slotRouter) reportUnusedLocked() {
	why := maps.Clone(r.refused)
	for _, hidden := range r.hidden {
		for p, reason := range hidden {
			mak.Set(&why, p, reason)
		}
	}
	reportUnused(r.health, unusedRoutes, why, netip.Prefix.Compare)
}

const unusedArg health.Arg = "unused"

// reportUnused updates w, a warning about settings of the tailnet that the slot
// doesn't use. The keys of why are those, and the values are the reasons.
func reportUnused[K comparable](h *health.Tracker, w *health.Warnable, why map[K]string, compare func(a, b K) int) {
	if len(why) == 0 {
		h.SetHealthy(w)
		return
	}
	h.SetUnhealthy(w, health.Args{unusedArg: listed(newReasons(why, nil, compare), maxInStatus)})
}

func (r *slotRouter) reconcileFamily(conn *rtnl, family uint8) error {
	rules := slotRules(r.slot)
	lookup := rules[len(rules)-1]
	for _, rule := range rules[:len(rules)-1] {
		err := conn.addRule(family, rule)
		if family == unix.AF_INET6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)) {
			return nil // The host has IPv6 turned off.
		}
		if err != nil {
			return errors.Join(err, conn.deleteRule(family, lookup))
		}
	}
	var addrErr error
	if family == unix.AF_INET || r.hasIPv6() {
		addrErr = r.setAddr(conn, family, r.addr(family))
		if err := r.setRoutes(conn, family); err != nil {
			return errors.Join(addrErr, err, conn.deleteRule(family, lookup))
		}
	}
	return errors.Join(addrErr, conn.addRule(family, lookup))
}

func (r *slotRouter) addr(family uint8) netip.Addr {
	if family == unix.AF_INET6 {
		return r.ip6
	}
	return r.ip4
}

// hasIPv6 reports whether the slot's interface can have IPv6 addresses.
func (r *slotRouter) hasIPv6() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + r.ifName + "/disable_ipv6")
	return err == nil && strings.TrimSpace(string(b)) == "0"
}

// setLink turns the interface on or off.
func (r *slotRouter) setLink(up bool) error {
	conn, err := dialRTNL()
	if err != nil {
		return err
	}
	defer conn.Close()
	header := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(header[4:], uint32(r.ifIdx))
	if up {
		binary.NativeEndian.PutUint32(header[8:], unix.IFF_UP)
	}
	binary.NativeEndian.PutUint32(header[12:], unix.IFF_UP) // what to change
	if err := conn.change(unix.RTM_NEWLINK, 0, header, nil); err != nil {
		return fmt.Errorf("setting %s up or down: %w", r.ifName, err)
	}
	return nil
}

// setAddr makes ip, an address in the tailnet, the only one of the slot's
// addresses that the interface has. If ip is invalid, there is none.
func (r *slotRouter) setAddr(conn *rtnl, family uint8, ip netip.Addr) error {
	var want netip.Prefix
	if ip.IsValid() {
		ip = r.slot.ToHost(ip)
		want = netip.PrefixFrom(ip, ip.BitLen())
	}
	objs, err := conn.list(unix.RTM_GETADDR, family)
	if err != nil {
		return fmt.Errorf("listing %s addresses: %w", ipVersion(family), err)
	}
	have := false
	for _, o := range objs {
		if binary.NativeEndian.Uint32(o.data[4:]) != uint32(r.ifIdx) {
			continue
		}
		b := o.attrs[unix.IFA_LOCAL]
		if b == nil {
			b = o.attrs[unix.IFA_ADDRESS]
		}
		got, ok := netip.AddrFromSlice(b)
		if !ok || !r.slot.IPv4Range().Contains(got) && !r.slot.IPv6Range().Contains(got) {
			continue
		}
		p := netip.PrefixFrom(got, int(o.data[1]))
		if p == want {
			have = true
		} else if err := conn.delete(unix.RTM_DELADDR, o); err != nil {
			return fmt.Errorf("removing address %v: %w", p, err)
		}
	}
	if have || !want.IsValid() {
		return nil
	}
	header := make([]byte, unix.SizeofIfAddrmsg)
	header[0], header[1] = family, byte(want.Bits())
	binary.NativeEndian.PutUint32(header[4:], uint32(r.ifIdx))
	err = conn.change(unix.RTM_NEWADDR, netlink.Create|netlink.Replace, header, func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.IFA_LOCAL, ip.AsSlice())
		ae.Bytes(unix.IFA_ADDRESS, ip.AsSlice())
	})
	if err != nil {
		return fmt.Errorf("adding address %v: %w", want, err)
	}
	return nil
}

// slotRoute says what the kernel should do with packets to dst.
type slotRoute struct {
	dst netip.Prefix
	typ uint8 // such as [unix.RTN_THROW]
}

// setRoutes makes the slot's routing table what it should be. After an error, the
// table may take traffic that isn't for the tailnet.
func (r *slotRouter) setRoutes(conn *rtnl, family uint8) error {
	objs, err := conn.list(unix.RTM_GETROUTE, family)
	if err != nil {
		return fmt.Errorf("listing %s routes: %w", ipVersion(family), err)
	}
	have := map[int]slotRoute{} // by index in objs
	var slot0, host []netip.Prefix
	hostNeeds := hostDNSServers()
	for i, o := range objs {
		if binary.NativeEndian.Uint32(o.data[8:])&unix.RTM_F_CLONED != 0 {
			continue // The kernel has learned something, such as an MTU, for one address in a route.
		}
		dst, ok := netip.AddrFromSlice(o.attrs[unix.RTA_DST])
		if !ok { // the default route
			dst = netip.IPv4Unspecified()
			if family == unix.AF_INET6 {
				dst = netip.IPv6Unspecified()
			}
		}
		rt := slotRoute{netip.PrefixFrom(dst, int(o.data[1])), o.data[7]}
		switch o.num(unix.RTA_TABLE) {
		case slotTable + uint32(r.slot):
			have[i] = rt
		case slot0Table:
			if rt.typ != unix.RTN_THROW {
				slot0 = append(slot0, rt.dst)
			}
		case unix.RT_TABLE_MAIN, unix.RT_TABLE_DEFAULT:
			if rt.typ != unix.RTN_THROW {
				host = append(host, rt.dst)
				hostNeeds = append(hostNeeds, o.gateways()...)
			}
		}
	}
	own := r.slot.IPv4Range()
	if family == unix.AF_INET6 {
		own = r.slot.IPv6Range()
	}
	var accepted []netip.Prefix
	for _, p := range r.accepted {
		if p.Addr().Is4() == own.Addr().Is4() {
			accepted = append(accepted, p)
		}
	}
	routes, throw, hidden := slotTableRoutes(accepted, slot0, host, hostNeeds)
	logList(r.logf, "not using routes", newReasons(hidden, r.hidden[family], netip.Prefix.Compare))
	r.hidden[family] = hidden

	missing := map[slotRoute]bool{{own, unix.RTN_UNICAST}: true}
	for _, p := range routes {
		missing[slotRoute{p, unix.RTN_UNICAST}] = true
	}
	for _, p := range throw {
		missing[slotRoute{p, unix.RTN_THROW}] = true
	}
	for i, rt := range have {
		o := objs[i]
		if missing[rt] && o.data[5] == unix.RTPROT_KERNEL && (rt.typ == unix.RTN_THROW || o.num(unix.RTA_OIF) == uint32(r.ifIdx)) {
			delete(missing, rt)
			delete(have, i)
		}
	}

	// What is left in have is stale. A subnet route is only safe with its throw
	// routes, so add those before it and remove them after it.
	add := func(typ uint8) error {
		for rt := range missing {
			if rt.typ == typ {
				if err := r.addRoute(conn, rt); err != nil {
					return fmt.Errorf("adding route %v: %w", rt.dst, err)
				}
			}
		}
		return nil
	}
	remove := func(isThrow bool) error {
		for i, rt := range have {
			if (rt.typ == unix.RTN_THROW) == isThrow {
				if err := conn.delete(unix.RTM_DELROUTE, objs[i]); err != nil {
					return fmt.Errorf("deleting route %v: %w", rt.dst, err)
				}
			}
		}
		return nil
	}
	if err := add(unix.RTN_THROW); err != nil {
		return err
	}
	if err := remove(false); err != nil {
		return err
	}
	if err := add(unix.RTN_UNICAST); err != nil {
		return err
	}
	return remove(true)
}

// addRoute adds a route to the slot's table, in place of any other for the same
// addresses.
//
// It is marked as the kernel's because systemd-networkd deletes routes that it
// doesn't know, except those.
func (r *slotRouter) addRoute(conn *rtnl, rt slotRoute) error {
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = unix.AF_INET
	if rt.dst.Addr().Is6() {
		header[0] = unix.AF_INET6
	}
	header[1] = byte(rt.dst.Bits())
	header[5] = unix.RTPROT_KERNEL
	// If a new route of the host has a gateway but no interface, the kernel looks
	// up the gateway, and ignores the routes with a wider scope than this. Without
	// it on the throw routes, the host's default route could go to the tailnet.
	header[6] = unix.RT_SCOPE_LINK
	header[7] = rt.typ
	return conn.change(unix.RTM_NEWROUTE, netlink.Create|netlink.Replace, header, func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.RTA_TABLE, slotTable+uint32(r.slot))
		ae.Bytes(unix.RTA_DST, rt.dst.Addr().AsSlice())
		if rt.typ == unix.RTN_UNICAST {
			ae.Uint32(unix.RTA_OIF, uint32(r.ifIdx))
		}
	})
}
