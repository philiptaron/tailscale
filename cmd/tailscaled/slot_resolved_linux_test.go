// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/net/dns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tstest"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
)

// testResolved is a systemd-resolved on a private host, which looks up names for
// all programs there.
type testResolved struct {
	logFile string
	stop    func(syscall.Signal) error
}

// useResolved sets up a private host to use systemd-resolved, and starts it.
func useResolved(t *testing.T) *testResolved {
	t.Helper()
	bus := hostCommands["dbus-daemon"]
	if bus == "" || hostCommands["systemd-resolved"] == "" {
		t.Skip("needs dbus-daemon and systemd-resolved")
	}
	// Both change to users of their own.
	for name, content := range map[string]string{
		"/etc/passwd":                "root:x:0:0::/:/bin/sh\nsystemd-resolve:x:0:0::/:/bin/sh\nmessagebus:x:0:0::/:/bin/sh\n",
		"/etc/group":                 "root:x:0:\nsystemd-resolve:x:0:\nmessagebus:x:0:\n",
		"/etc/nsswitch.conf":         "passwd: files\ngroup: files\nhosts: files dns\n",
		"/etc/systemd/resolved.conf": "[Resolve]\nFallbackDNS=\n",
		"/etc/dbus.conf": `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
			<busconfig>
				<type>system</type>
				<listen>unix:path=/run/dbus/system_bus_socket</listen>
				<auth>EXTERNAL</auth>
				<policy context="default">
					<allow own="*"/>
					<allow send_type="method_call"/>
					<allow send_type="method_return"/>
					<allow send_type="error"/>
					<allow send_type="signal"/>
					<allow receive_type="method_call"/>
					<allow receive_type="method_return"/>
					<allow receive_type="error"/>
					<allow receive_type="signal"/>
				</policy>
			</busconfig>`,
	} {
		if err := os.WriteFile(name, []byte(content), 0644); errors.Is(err, os.ErrNotExist) {
			if err := errors.Join(os.Mkdir("/etc/systemd", 0755), os.WriteFile(name, []byte(content), 0644)); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(
		os.Symlink("/run/systemd/resolve/stub-resolv.conf", "/etc/resolv.conf"),
		os.Mkdir("/run/dbus", 0755),
		os.MkdirAll("/run/systemd/netif/links", 0755), // where systemd-networkd would say what it manages
	); err != nil {
		t.Fatal(err)
	}
	log, stop := startProcess(t, onThisHost, exec.Command(bus, "--config-file=/etc/dbus.conf", "--nofork", "--nopidfile"))
	t.Cleanup(func() {
		stop(syscall.SIGTERM)
		if t.Failed() {
			b, _ := os.ReadFile(log)
			t.Logf("dbus-daemon's output:\n%s", b)
		}
	})
	r := new(testResolved)
	r.start(t)
	t.Cleanup(func() {
		r.stop(syscall.SIGTERM)
		if t.Failed() {
			b, _ := os.ReadFile(r.logFile)
			t.Logf("systemd-resolved's output:\n%s", b)
		}
	})
	return r
}

func (r *testResolved) start(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll("/run/systemd/resolve", 0755); err != nil {
		t.Fatal(err)
	}
	r.logFile, r.stop = startProcess(t, onThisHost, &exec.Cmd{
		Path: hostCommands["systemd-resolved"],
		Args: []string{"systemd-resolved"},
		Env:  []string{"SYSTEMD_LOG_TARGET=console"},
	})
	if err := tstest.WaitFor(10*time.Second, func() error { return resolve1("FlushCaches") }); err != nil {
		t.Fatalf("systemd-resolved: %v", err)
	}
}

// resolve1 calls a method of systemd-resolved.
func resolve1(method string, args ...any) error {
	conn, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	return conn.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").
		Call("org.freedesktop.resolve1.Manager."+method, 0, args...).Err
}

func resolve1Property(t *testing.T, name string, dst any) {
	t.Helper()
	conn, err := dbus.SystemBus()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").
		StoreProperty("org.freedesktop.resolve1.Manager."+name, dst); err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
}

// setLinkDNS changes systemd-resolved's settings for an interface, as other
// programs on a host do. Domains that start with ~ are not for searching. Lookups
// for all other names go there too, unless it is an interface of Tailscale.
func setLinkDNS(t *testing.T, ifName, server string, domains ...string) {
	t.Helper()
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		t.Fatal(err)
	}
	type linkServer struct {
		Family  int32
		Address []byte
	}
	type linkDomain struct {
		Name      string
		RouteOnly bool
	}
	servers := []linkServer{}
	if server != "" {
		ip := netip.MustParseAddr(server)
		family := int32(unix.AF_INET)
		if ip.Is6() {
			family = unix.AF_INET6
		}
		servers = append(servers, linkServer{family, ip.AsSlice()})
	}
	names := []linkDomain{}
	for _, d := range domains {
		name, routeOnly := strings.CutPrefix(d, "~")
		names = append(names, linkDomain{name, routeOnly})
	}
	if err := errors.Join(
		resolve1("SetLinkDNS", int32(iface.Index), servers),
		resolve1("SetLinkDomains", int32(iface.Index), names),
		resolve1("SetLinkDefaultRoute", int32(iface.Index), !strings.HasPrefix(ifName, "tailscale")),
		resolve1("SetLinkDNSSEC", int32(iface.Index), "no"), // the default in some builds isn't
	); err != nil {
		t.Fatal(err)
	}
}

// linkDNS returns systemd-resolved's settings for an interface, or its global
// settings if ifName is empty. Instead of the domains for reverse lookups, it has
// how many there are.
func linkDNS(t *testing.T, ifName string) string {
	t.Helper()
	index := 0
	if ifName != "" {
		iface, err := net.InterfaceByName(ifName)
		if err != nil {
			t.Fatal(err)
		}
		index = iface.Index
	}
	var servers []struct {
		Index, Family int32
		Address       []byte
	}
	var domains []struct {
		Index     int32
		Name      string
		RouteOnly bool
	}
	resolve1Property(t, "DNS", &servers)
	resolve1Property(t, "Domains", &domains)
	var ret []string
	for _, s := range servers {
		if s.Index == int32(index) {
			ip, _ := netip.AddrFromSlice(s.Address)
			ret = append(ret, ip.String())
		}
	}
	reverse := 0
	for _, d := range domains {
		switch {
		case d.Index != int32(index):
		case strings.HasSuffix(d.Name, ".arpa"):
			reverse++
		case d.RouteOnly:
			ret = append(ret, "~"+d.Name)
		default:
			ret = append(ret, d.Name)
		}
	}
	if reverse > 0 {
		ret = append(ret, fmt.Sprintf("+%d", reverse))
	}
	if index == 0 {
		return strings.Join(ret, " ")
	}
	conn, err := dbus.SystemBus()
	if err != nil {
		t.Fatal(err)
	}
	var link dbus.ObjectPath
	var isDefault bool
	if err := errors.Join(
		conn.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").
			Call("org.freedesktop.resolve1.Manager.GetLink", 0, int32(index)).Store(&link),
		conn.Object("org.freedesktop.resolve1", link).
			StoreProperty("org.freedesktop.resolve1.Link.DefaultRoute", &isDefault),
	); err != nil {
		t.Fatal(err)
	}
	if isDefault {
		ret = append(ret, "default")
	}
	return strings.Join(ret, " ")
}

// wantResolvedAtRest checks that nothing goes on changing systemd-resolved's
// settings. It writes its files each time, even if a call changes nothing.
func wantResolvedAtRest(t *testing.T, what string) {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := unix.InotifyAddWatch(fd, "/run/systemd/resolve", unix.IN_CREATE|unix.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		time.Sleep(300 * time.Millisecond)
		if _, err := unix.Read(fd, make([]byte, 1<<16)); err != unix.EAGAIN {
			return errors.New("something goes on changing systemd-resolved's settings")
		}
		return nil
	}); err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

// TestSlotConfiguratorWithoutInotify checks that an extra slot works on a host that
// already has as many inotify instances as the kernel allows.
func TestSlotConfiguratorWithoutInotify(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	useResolved(t)
	const limit = "/proc/sys/user/max_inotify_instances" // of this user namespace
	if err := errors.Join(
		unix.Mount(limit, limit, "", unix.MS_BIND, ""),
		unix.MountSetattr(unix.AT_FDCWD, limit, 0, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}),
		os.WriteFile(limit, []byte("0"), 0),
	); err != nil {
		t.Skipf("can't change the limit here: %v", err)
	}
	r, _ := newTestSlotRouter(t)
	if err := r.Up(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	links := make(chan []dns.LinkDomain, 100)
	c, err := dns.NewSlotConfigurator(dns.SlotConfiguratorOpts{
		Logf:          t.Logf,
		Health:        health.NewTracker(eventbustest.NewBus(t)),
		Slot:          1,
		Interface:     "tailscale1",
		OnLinkDomains: func(domains []dns.LinkDomain) { links <- domains },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-links:
	case <-time.After(5 * time.Second):
		t.Error("timeout waiting for other interfaces' domains")
	}
	if err := c.SetDNS(dns.OSConfig{
		Nameservers:  []netip.Addr{tsaddr.TailscaleServiceIP()},
		MatchDomains: []dnsname.FQDN{"corp.example."},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		return wantSame("settings", linkDNS(t, "tailscale1"), "240.36.100.100 ~corp.example")
	}); err != nil {
		t.Error(err)
	}
}

// TestSlotConfigurator checks an extra slot's settings in systemd-resolved, and
// that it leaves all others alone.
func TestSlotConfigurator(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	resolved := useResolved(t)
	ip(t, `
		link add eth0 type dummy
		addr add 192.0.2.1/24 dev eth0
		link set eth0 up
		route add default via 192.0.2.254
		link add tailscale0 type dummy
		link set tailscale0 up
		link add tailscale1 type dummy
		addr add 240.0.0.1/32 dev tailscale1
		link set tailscale1 up`)
	const lan = "192.0.2.53 lan ~office.example"
	setLinkDNS(t, "eth0", "192.0.2.53", "lan", "~office.example")
	if got := linkDNS(t, "eth0"); got != lan+" default" {
		t.Fatalf("the LAN has %q", got)
	}

	quad100, quad100v6 := netip.MustParseAddr("100.100.100.100"), netip.MustParseAddr("fd7a:115c:a1e0::53")
	good := dns.OSConfig{
		Nameservers:   []netip.Addr{quad100, quad100v6},
		SearchDomains: fqdns("work.ts.net"),
		MatchDomains:  fqdns("0.240.in-addr.arpa", "corp.example", "work.ts.net"),
	}
	const want = "240.36.100.100 ~corp.example work.ts.net +1"

	ht := health.NewTracker(eventbustest.NewBus(t))
	links := make(chan []dns.LinkDomain, 100)
	gotLinks, goOn := make(chan struct{}), make(chan struct{})
	var firstLinks sync.Once
	start := time.Now()
	c, err := dns.NewSlotConfigurator(dns.SlotConfiguratorOpts{
		Logf:      t.Logf,
		Health:    ht,
		Slot:      1,
		Interface: "tailscale1",
		OnLinkDomains: func(domains []dns.LinkDomain) {
			firstLinks.Do(func() {
				close(gotLinks)
				<-goOn
			})
			links <- domains
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The slot's domains depend on those of the others. So while it doesn't know
	// that these have changed, its own settings have to wait.
	<-gotLinks
	setLinkDNS(t, "eth0", "192.0.2.53", "corp.example")
	if err := c.SetDNS(good); err != nil {
		t.Error(err)
	}
	if got := linkDNS(t, "tailscale1"); got != "" {
		t.Errorf("before the slot knows other interfaces' domains, it has %q", got)
	}
	setLinkDNS(t, "eth0", "192.0.2.53", "lan", "~office.example")
	close(goOn)
	wantLinks := func(want ...dns.LinkDomain) {
		t.Helper()
		select {
		case got := <-links:
			if !slices.Equal(got, want) {
				t.Errorf("other interfaces have %v; want %v", got, want)
			}
			t.Logf("known after %v", time.Since(start))
		case <-time.After(40 * time.Second): // Before version 257, it says nothing when an interface is gone.
			t.Errorf("timeout waiting for %v", want)
		}
	}
	wantLinks(dns.LinkDomain{Interface: "eth0", Domain: "lan."}, dns.LinkDomain{Interface: "eth0", Domain: "office.example."})

	set := func(cfg dns.OSConfig) {
		t.Helper()
		if err := c.SetDNS(cfg); err != nil {
			t.Fatal(err)
		}
	}
	wantSlot := func(what, want string) {
		t.Helper()
		start := time.Now()
		if err := tstest.WaitFor(15*time.Second, func() error {
			if got := linkDNS(t, "tailscale1"); got != want {
				return fmt.Errorf("the slot has %q; want %q", got, want)
			}
			return nil
		}); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		t.Logf("%s: after %v", what, time.Since(start))
		if got := linkDNS(t, "eth0"); got != lan+" default" {
			t.Errorf("%s: the LAN has %q", what, got)
		}
		wantResolvedAtRest(t, what)
	}
	wantStatus := func(what, want string) {
		t.Helper()
		if err := tstest.WaitFor(15*time.Second, func() error {
			if got := strings.Join(ht.Strings(), "\n"); !strings.Contains(got, want) || want == "" && got != "" {
				return fmt.Errorf("status is %q; want %q", got, want)
			}
			return nil
		}); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		wantResolvedAtRest(t, what)
	}

	set(good)
	wantSlot("first settings", want)
	wantStatus("first settings", "")

	set(dns.OSConfig{Nameservers: []netip.Addr{quad100v6}, MatchDomains: fqdns("work.ts.net")})
	wantSlot("only IPv6", "fd7a:115c:a201::53 ~work.ts.net")
	for what, bad := range map[string]dns.OSConfig{
		"no domains":            {Nameservers: []netip.Addr{quad100}},
		"no domains to match":   {Nameservers: []netip.Addr{quad100}, SearchDomains: fqdns("work.ts.net")},
		"all names":             {Nameservers: []netip.Addr{quad100}, MatchDomains: []dnsname.FQDN{"."}},
		"all names and another": {Nameservers: []netip.Addr{quad100}, MatchDomains: []dnsname.FQDN{"work.ts.net.", "."}},
		"no server":             {SearchDomains: fqdns("work.ts.net")},
		"nothing":               {},
	} {
		set(good)
		wantSlot("before "+what, want)
		set(bad)
		wantSlot(what, "")
		wantStatus(what, "")
	}
	set(good)
	set(dns.OSConfig{Nameservers: []netip.Addr{quad100}, MatchDomains: []dnsname.FQDN{"work.ts.net.", `\999.example.`}})
	wantSlot("a domain that systemd-resolved refuses", "")
	wantStatus("a domain that systemd-resolved refuses", "systemd-resolved refused the settings for tailscale1")
	set(good)
	wantSlot("again", want)
	wantStatus("again", "")

	tailscale1, err := net.InterfaceByName("tailscale1")
	if err != nil {
		t.Fatal(err)
	}
	if err := resolve1("RevertLink", int32(tailscale1.Index)); err != nil {
		t.Fatal(err)
	}
	wantSlot("another program removes the settings", want)

	start = time.Now()
	setLinkDNS(t, "tailscale0", "100.100.100.100", "main.ts.net")
	wantLinks(dns.LinkDomain{Interface: "eth0", Domain: "lan."}, dns.LinkDomain{Interface: "eth0", Domain: "office.example."}, dns.LinkDomain{Interface: "tailscale0", Domain: "main.ts.net."})
	start = time.Now()
	ip(t, "link del tailscale0")
	wantLinks(dns.LinkDomain{Interface: "eth0", Domain: "lan."}, dns.LinkDomain{Interface: "eth0", Domain: "office.example."})

	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		resolved.stop(sig)
		resolved.start(t)
		wantSlot(fmt.Sprintf("systemd-resolved restarts after %v", sig), want)
	}
	resolved.stop(syscall.SIGTERM)
	set(good)
	wantStatus("without systemd-resolved", "systemd-resolved doesn't answer")
	if err := os.RemoveAll("/run/systemd/resolve"); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	resolved.start(t)
	wantLinks()
	start = time.Now()
	setLinkDNS(t, "eth0", "192.0.2.53", "lan", "~office.example")
	wantLinks(dns.LinkDomain{Interface: "eth0", Domain: "lan."}, dns.LinkDomain{Interface: "eth0", Domain: "office.example."})
	wantSlot("systemd-resolved starts with nothing", want)
	wantStatus("systemd-resolved starts with nothing", "")

	resolvConf := func(change func() error) {
		t.Helper()
		if err := errors.Join(os.Remove("/etc/resolv.conf"), change()); err != nil {
			t.Fatal(err)
		}
		// Something changes in systemd-resolved, too.
		if err := os.WriteFile("/run/systemd/resolve/test", nil, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove("/run/systemd/resolve/test"); err != nil {
			t.Fatal(err)
		}
	}
	useStub := func() error { return os.Symlink("/run/systemd/resolve/stub-resolv.conf", "/etc/resolv.conf") }
	const notUsed = "this host's programs don't use systemd-resolved"
	resolvConf(func() error { return os.WriteFile("/etc/resolv.conf", []byte("nameserver 192.0.2.53\n"), 0644) })
	wantSlot("programs ask another server", "")
	wantStatus("programs ask another server", notUsed)
	set(dns.OSConfig{})
	wantStatus("programs ask another server, but there is nothing to set", "")
	set(good)
	wantStatus("programs ask another server, and there are settings", notUsed)
	resolvConf(useStub)
	wantSlot("programs ask systemd-resolved again", want)
	resolvConf(func() error { return os.Symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf") })
	wantSlot("programs ask systemd-resolved's servers", "")
	wantStatus("programs ask systemd-resolved's servers", notUsed)
	if err := os.WriteFile("/etc/nsswitch.conf", []byte("hosts: resolve [!UNAVAIL=return] dns\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resolvConf(func() error { return os.WriteFile("/etc/resolv.conf", []byte("nameserver 192.0.2.53\n"), 0644) })
	wantSlot("glibc asks systemd-resolved, others another server", want)
	resolvConf(func() error { return os.Symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf") })
	wantSlot("glibc asks systemd-resolved, others its servers", "")
	if err := os.Remove("/etc/nsswitch.conf"); err != nil {
		t.Fatal(err)
	}
	resolvConf(useStub)
	wantSlot("programs ask systemd-resolved again", want)

	networkdSays := func(state string) {
		t.Helper()
		if err := errors.Join(
			os.WriteFile("/run/state", []byte("ADMIN_STATE="+state+"\n"), 0644),
			os.Rename("/run/state", fmt.Sprintf("/run/systemd/netif/links/%d", tailscale1.Index)),
		); err != nil {
			t.Fatal(err)
		}
	}
	set(dns.OSConfig{})
	networkdSays("configured")
	if err := tstest.WaitFor(10*time.Second, func() error {
		if err := resolve1("SetLinkLLMNR", int32(tailscale1.Index), "no"); err != nil {
			return nil
		}
		return errors.New("systemd-resolved doesn't know it yet")
	}); err != nil {
		t.Fatal(err)
	}
	set(good)
	wantStatus("systemd-networkd manages the interface", "systemd-networkd manages tailscale1")
	networkdSays("unmanaged")
	wantSlot("systemd-networkd doesn't manage the interface", want)

	if err := c.Close(); err != nil {
		t.Error(err)
	}
	wantSlot("closed", "")
	set(good)
	if got := linkDNS(t, "tailscale1"); got != "" {
		t.Errorf("after closing, the slot has %q", got)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}
