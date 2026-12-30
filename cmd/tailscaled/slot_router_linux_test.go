// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tstun"
	"tailscale.com/tstest"
	"tailscale.com/types/logger"
	"tailscale.com/types/preftype"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/set"
	"tailscale.com/wgengine/router"
)

// newTestTUN makes a network interface with a queue of packets, like
// tailscaled's.
func newTestTUN(t *testing.T, name string) tun.Device {
	t.Helper()
	dev, _, err := tstun.New(t.Logf, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	go func() {
		for range dev.Events() {
		}
	}()
	return dev
}

// newTestSlotRouter returns a router for slot 1 and the device that it controls.
func newTestSlotRouter(t *testing.T) (*slotRouter, *tstun.SlotDevice) {
	t.Helper()
	dev := tstun.NewSlotDevice(t.Logf, 1, newTestTUN(t, tsaddr.Slot(1).InterfaceName()))
	return newTestSlotRouterFor(t, 1, dev), dev
}

func newTestSlotRouterFor(t *testing.T, s tsaddr.Slot, dev *tstun.SlotDevice) *slotRouter {
	t.Helper()
	bus := eventbustest.NewBus(t)
	r, err := newSlotRouter(s, router.NewOpts{Logf: t.Logf, Tun: dev, Health: health.NewTracker(bus), Bus: bus})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// slotAddrs lists the addresses of a slot's interface, except those that the
// kernel makes by itself.
func slotAddresses(t *testing.T, ifName string) (ret []string) {
	t.Helper()
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if !strings.HasPrefix(a.String(), "fe80:") {
			ret = append(ret, a.String())
		}
	}
	slices.Sort(ret)
	return ret
}

// slotPolicy lists the policy rules and routes of slot 1.
func slotPolicy(t *testing.T) string {
	t.Helper()
	var ret strings.Builder
	for _, family := range []string{"-4", "-6"} {
		for line := range strings.Lines(ip(t, family+" -N -d rule show")) {
			pref, _, _ := strings.Cut(line, ":")
			if slices.Contains([]string{"3901", "4001", "4101"}, pref) && strings.Contains(line, " proto 2") {
				ret.WriteString(strings.Join(strings.Fields(line), " ") + "\n")
			}
		}
		out, _ := exec.Command(hostCommands["ip"], family, "-N", "-d", "route", "show", "table", "4001").Output()
		for line := range strings.Lines(string(out)) {
			// The rest are defaults, which differ between versions.
			line, _, _ = strings.Cut(strings.Join(strings.Fields(line), " "), " metric ")
			line, _, _ = strings.Cut(line, " scope ")
			for _, typ := range []struct{ number, name string }{{"1 ", ""}, {"9 ", "throw "}} {
				if rest, ok := strings.CutPrefix(line, typ.number); ok {
					line = typ.name + rest
					break
				}
			}
			ret.WriteString(line + "\n")
		}
	}
	return ret.String()
}

// lines returns the non-empty lines of s without the space around them.
func lines(s string) string {
	var ret strings.Builder
	for line := range strings.Lines(s) {
		if line = strings.TrimSpace(line); line != "" {
			ret.WriteString(line + "\n")
		}
	}
	return ret.String()
}

const (
	slotRules4 = `
		3901: from all iif tailscale0 goto 4101 proto 2
		4001: from all fwmark 0/0xff0000 lookup 4001 proto 2
		4101: from all nop proto 2`
	slotRules6 = slotRules4
)

func TestSlotRouter(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addSlot0Firewall(t)
	addOthersPolicy(t)
	ip(t, `
		link add lan0 type dummy
		link set lan0 addrgenmode none up
		addr add 10.1.0.1/16 dev lan0
		-6 addr add fd00:1:1::1/64 dev lan0 nodad
		-4 route add default via 10.2.0.1 dev lan0 onlink
		-6 route add default via fd00:1:2::1 dev lan0 onlink`)
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 10.9.0.53\nnameserver fd00:1:9::53\n"), 0644); err != nil {
		t.Fatal(err)
	}
	r, dev := newTestSlotRouter(t)
	before, firewall := hostPolicy(t), firewallChains(t)
	settings := func() string {
		var ret []byte
		for _, name := range []string{"ipv4/ip_forward", "ipv4/conf/all/rp_filter", "ipv4/conf/tailscale1/rp_filter", "ipv4/conf/all/src_valid_mark", "ipv6/conf/all/forwarding"} {
			b, err := os.ReadFile("/proc/sys/net/" + name)
			if err != nil {
				t.Fatal(err)
			}
			ret = append(ret, b...)
		}
		return string(ret)
	}
	kernelSettings := settings()
	// Left by a tailscaled that crashed, perhaps of another version.
	addSlot1Policy(t)
	ip(t, `
		-4 rule add pref 4001 lookup main protocol kernel
		-6 rule add pref 4001 lookup main protocol kernel`)

	check := func(what, policy string, addrs ...string) {
		t.Helper()
		if got, want := slotPolicy(t), lines(policy); got != want {
			t.Errorf("%s: rules and routes:\n%s\nwant:\n%s", what, got, want)
		}
		if got := slotAddresses(t, "tailscale1"); !slices.Equal(got, addrs) {
			t.Errorf("%s: addresses %q; want %q", what, got, addrs)
		}
		if got := firewallChains(t); got != firewall {
			t.Errorf("%s: firewall:\n%s\nwant:\n%s", what, got, firewall)
		}
		if got := settings(); got != kernelSettings {
			t.Errorf("%s: kernel settings %q; want %q", what, got, kernelSettings)
		}
	}
	// checkStatus checks which unused routes "tailscale status" lists.
	checkStatus := func(want ...string) {
		t.Helper()
		got := strings.Join(r.health.Strings(), "\n")
		if len(want) == 0 && got != "" {
			t.Errorf("status shows %q; want nothing", got)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("status shows %q; want %q", got, w)
			}
		}
	}
	const own4, own6 = "240.0.0.0/10 dev tailscale1 proto 2\n", "fd7a:115c:a201::/48 dev tailscale1 proto 2\n"
	none := slotRules4 + "\n" + own4 + slotRules6 + "\n" + own6
	if err := r.Up(); err != nil {
		t.Fatal(err)
	}
	check("up", none)

	set := func(cfg *router.Config) {
		t.Helper()
		if err := r.Set(cfg); err != nil {
			t.Errorf("Set(%+v): %v", cfg, err)
		}
	}
	set(nil)
	check("no configuration", none)

	set(&router.Config{
		LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"),
		Routes: prefixes("100.64.1.2/32", "fd7a:115c:a1e0::1:2/128", "100.100.100.100/32",
			"10.0.0.0/8", "10.1.2.0/24", "8.8.8.0/24", "fd00:1::/32", "fd00:1:1::1/128"),
	})
	check("addresses and routes", slotRules4+`
		8.8.8.0/24 dev tailscale1 proto 2
		10.0.0.0/8 dev tailscale1 proto 2
		throw 10.1.0.0/16 proto 2
		throw 10.2.0.1 proto 2
		throw 10.9.0.53 proto 2
		240.0.0.0/10 dev tailscale1 proto 2`+slotRules6+`
		throw fd00:1:1::/64 dev lo proto 2
		throw fd00:1:2::1 dev lo proto 2
		throw fd00:1:9::53 dev lo proto 2
		fd00:1::/32 dev tailscale1 proto 2
		fd7a:115c:a201::/48 dev tailscale1 proto 2`,
		"240.0.1.1/32", "fd7a:115c:a201::1:1/128")
	checkStatus("10.1.2.0/24 (this host has its own route), fd00:1:1::1/128 (this host has its own route)")
	// If a new route of the host has only a gateway, the kernel finds the
	// interface.
	for _, route := range []string{"-4 route %s 198.18.0.0/15 via 10.1.0.2", "-6 route %s 2001:db8::/32 via fd00:1:1::2"} {
		ip(t, fmt.Sprintf(route, "add"))
		if got := ip(t, fmt.Sprintf(route, "show")); !strings.Contains(got, " dev lan0 ") {
			t.Errorf("the kernel turned %q into %q", route, got)
		}
		ip(t, fmt.Sprintf(route, "del"))
	}

	// None of this may do anything, even if a control server sends it.
	set(&router.Config{
		LocalAddrs: prefixes("10.9.9.9/32", "100.100.100.100/32", "240.64.0.1/32", "fd00::1/128", "fd7a:115c:a1e0::53/128",
			"100.64.1.9/32", "fd7a:115c:a1e0::1:9/128", "100.64.1.10/32"),
		Routes: prefixes("0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "100.0.0.0/8",
			"240.64.0.0/10", "fd7a:115c:a202::/48", "fd7a:115c:a200::/40", "fe80::/10", "127.0.0.0/8", "169.254.169.254/32"),
		LocalRoutes:       prefixes("10.1.0.0/16"),
		SubnetRoutes:      prefixes("10.1.0.0/16", "0.0.0.0/0", "::/0"),
		SNATSubnetRoutes:  true,
		StatefulFiltering: true,
		NetfilterMode:     preftype.NetfilterOn,
	})
	check("what an extra slot must ignore", none, "240.0.1.9/32", "fd7a:115c:a201::1:9/128")
	checkStatus("0.0.0.0/0 (only the main tailnet can use an exit node)", "fe80::/10 (it is neither a private nor a public network)")

	var many []netip.Prefix
	for i := range 30 {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{8, byte(i), 0, 0}), 16))
	}
	set(&router.Config{Routes: many})
	checkStatus("8.0.0.0/16 (it is too large", "8.19.0.0/16 (it is too large for a public network), and 10 more")

	set(nil)
	check("no configuration again", none)
	checkStatus()
	set(&router.Config{LocalAddrs: prefixes("100.64.1.1/32"), Routes: prefixes("10.0.0.0/8")})
	if err := r.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	check("closed", "")
	if err := r.Set(nil); err == nil {
		t.Error("Set after Close: no error")
	}
	// The device goes down with it, and with that the kernel's own routes.
	dev.Close()
	r.Close()
	if after := hostPolicy(t); after != withoutInterface(before, "tailscale1") {
		t.Errorf("after closing, rules and routes:\n%s\nwant:\n%s", after, before)
	}
}

func TestLogList(t *testing.T) {
	var got []string
	logf := func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }
	var many []int
	for i := range 5000 {
		many = append(many, i)
	}
	logList(logf, "has", nil)
	logList(logf, "has", newIn(many[1:5], []int{2, 5000}))
	if want := []string{"has: 1, 3, 4"}; !slices.Equal(got, want) {
		t.Errorf("logged %q; want %q", got, want)
	}
	got = nil
	logList(logf, "has", newIn(many, nil))
	logList(logf, "has", newIn(many[:maxInLog], nil))
	if len(got) != 2 || !strings.HasSuffix(got[0], fmt.Sprintf(" %d, and %d more", maxInLog-1, 5000-maxInLog)) || !strings.HasSuffix(got[1], fmt.Sprintf(" %d", maxInLog-1)) {
		t.Errorf("for many: %q", got)
	}

	// tailscaled logs through one of these.
	got = nil
	limited := logger.RateLimitedFn(logf, 5*time.Second, 5, 100)
	for i := range 20 {
		logList(limited, fmt.Sprintf("kind %d", i), []string{"a", "b"})
	}
	if len(got) != 20 {
		t.Errorf("of a line for each of 20 kinds, these were logged: %q", got)
	}

	got = newReasons(map[string]string{"b": "new", "a": "new", "c": "old", "d": "changed"}, map[string]string{"c": "old", "d": "old", "e": "old"}, strings.Compare)
	if want := []string{"a (new)", "b (new)", "d (changed)"}; !slices.Equal(got, want) {
		t.Errorf("new reasons are %q; want %q", got, want)
	}
}

// withoutInterface removes the lines about an interface.
func withoutInterface(s, ifName string) string {
	var ret strings.Builder
	for line := range strings.Lines(s) {
		if !strings.Contains(line, " dev "+ifName+" ") {
			ret.WriteString(line)
		}
	}
	return ret.String()
}

// TestSlotRouterRestores checks that the slot's rules and routes follow the host's
// own routes, and that they come back when another program deletes them.
func TestSlotRouterRestores(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addOthersPolicy(t)
	r, _ := newTestSlotRouter(t)
	if err := r.Up(); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(&router.Config{
		LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"),
		Routes:     prefixes("10.0.0.0/8", "10.1.0.0/16", "fd00:1::/32", "fd00:1:1::/64"),
	}); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		return slotPolicy(t) + strings.Join(slotAddresses(t, "tailscale1"), "\n")
	}
	normal := state()
	waitFor := func(what, want string) {
		t.Helper()
		if err := tstest.WaitFor(5*time.Second, func() error {
			if got := state(); got != want {
				return fmt.Errorf("%s:\n%s\nwant:\n%s", what, got, want)
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	for _, cmd := range []string{
		"-4 rule del pref 3901",
		"-4 rule del pref 4001 protocol kernel",
		"-4 rule del pref 4101",
		"-6 rule del pref 3901",
		"-6 rule del pref 4001 protocol kernel",
		"-6 rule del pref 4101",
		"-4 route flush table 4001",
		"-6 route flush table 4001",
		"route del 10.0.0.0/8 table 4001",
		"route add throw 10.2.0.0/16 table 4001",
		"addr del 240.0.1.1/32 dev tailscale1",
		"-6 addr del fd7a:115c:a201::1:1/128 dev tailscale1",
	} {
		time.Sleep(settle)
		ip(t, cmd)
		waitFor("after ip "+cmd, normal)
	}

	ip(t, `
		link add lan0 type dummy
		link set lan0 addrgenmode none up
		addr add 10.1.0.1/16 dev lan0
		addr add 10.2.0.1/24 dev lan0
		-6 addr add fd00:1:1::1/64 dev lan0 nodad
		-6 addr add fd00:1:2::1/64 dev lan0 nodad`)
	waitFor("on two more networks", lines(slotRules4+`
		10.0.0.0/8 dev tailscale1 proto 2
		throw 10.1.0.0/16 proto 2
		throw 10.2.0.0/24 proto 2
		240.0.0.0/10 dev tailscale1 proto 2`+slotRules6+`
		throw fd00:1:1::/64 dev lo proto 2
		throw fd00:1:2::/64 dev lo proto 2
		fd00:1::/32 dev tailscale1 proto 2
		fd7a:115c:a201::/48 dev tailscale1 proto 2`)+"240.0.1.1/32\nfd7a:115c:a201::1:1/128")
	ip(t, "link del lan0")
	waitFor("after leaving them", normal)

	// The host has only a default route to its gateways and DNS servers.
	waitForThrow := func(what string, want ...string) {
		t.Helper()
		if err := tstest.WaitFor(5*time.Second, func() error {
			var got []string
			missing := set.SetOf(strings.Split(normal, "\n"))
			for _, line := range strings.Split(state(), "\n") {
				if missing.Contains(line) {
					missing.Delete(line)
				} else if dst, ok := strings.CutPrefix(line, "throw "); ok {
					dst, _, _ = strings.Cut(dst, " ")
					got = append(got, dst)
				} else if !strings.HasPrefix(line, "3901:") && !strings.HasPrefix(line, "4") { // once for each IP version
					return fmt.Errorf("%s: unexpected %q", what, line)
				}
			}
			if !slices.Equal(got, want) || len(missing) > 0 {
				return fmt.Errorf("%s: throw routes for %q, and without %q; want %q", what, got, missing.Slice(), want)
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	ip(t, `
		link add wan0 type dummy
		link set wan0 addrgenmode none up
		addr add 198.51.100.2/32 dev wan0
		route add default via 10.3.0.1 dev wan0 onlink
		-6 route add default via fd00:1:3::1 dev wan0 onlink`)
	waitForThrow("with gateways", "10.3.0.1", "fd00:1:3::1")
	ip(t, `
		route replace default nexthop via 10.3.0.1 dev wan0 onlink nexthop via 10.3.0.2 dev wan0 onlink
		-6 route del default
		-6 route add default nexthop via fd00:1:3::1 dev wan0 onlink nexthop via fd00:1:3::2 dev wan0 onlink`)
	waitForThrow("with two gateways for each", "10.3.0.1", "10.3.0.2", "fd00:1:3::1", "fd00:1:3::2")
	ip(t, `
		route replace default dev wan0
		-6 route del default
		-6 route add default dev wan0`)
	waitForThrow("without gateways")
	for _, name := range []string{"/etc/resolv.conf", "/etc/resolv.pre-tailscale-backup.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf"} {
		time.Sleep(settle)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		// As several programs do. The address of the slot's own server is no
		// concern of the routes.
		if err := os.WriteFile(name+".new", []byte("nameserver 240.36.100.100\nnameserver 10.9.0.53\nnameserver fd00:1:9::53\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(name+".new", name); err != nil {
			t.Fatal(err)
		}
		waitForThrow("with DNS servers in "+name, "10.9.0.53", "fd00:1:9::53")
		for _, dst := range []string{"10.9.0.53", "fd00:1:9::53"} {
			if got := ip(t, "route get "+dst); !strings.Contains(got, " dev wan0 ") {
				t.Errorf("the route to the DNS server %s is %s", dst, got)
			}
		}
		// Others change the file itself.
		if err := os.WriteFile(name, []byte("nameserver 10.9.0.54\n"), 0644); err != nil {
			t.Fatal(err)
		}
		waitForThrow("with another DNS server in "+name, "10.9.0.54")
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
		waitForThrow("without " + name)
	}
	ip(t, "link del wan0")

	// Going down takes the routes along.
	time.Sleep(settle)
	ip(t, "link set tailscale1 down\n link set tailscale1 up")
	waitFor("after the interface went down and up", normal)
}

// TestSlotRouterLowestWins checks which tailnet gets traffic for the subnet routes
// that several have: the one in the lowest slot, and slot 0 is the lowest.
func TestSlotRouterLowestWins(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	ip(t, `
		link add tailscale0 type dummy
		link set tailscale0 addrgenmode none up
		addr add 100.64.1.1/32 dev tailscale0
		-6 addr add fd7a:115c:a1e0::1:1/128 dev tailscale0 nodad
		link add lan0 type dummy
		link set lan0 addrgenmode none up
		addr add 192.168.1.2/24 dev lan0
		-6 addr add fd19:1::2/64 dev lan0 nodad
		route add default via 192.168.1.1
		-6 route add default via fd19:1::1
		-4 rule add pref 5270 lookup 52
		-6 rule add pref 5270 lookup 52`)
	r1, _ := newTestSlotRouter(t)
	r2 := newTestSlotRouterFor(t, 2, tstun.NewSlotDevice(t.Logf, 2, newTestTUN(t, "tailscale2")))
	for _, r := range []*slotRouter{r1, r2} {
		if err := r.Up(); err != nil {
			t.Fatal(err)
		}
	}
	manyIn := func(p string, bits int) (ret []netip.Prefix) {
		n := netip.MustParsePrefix(p)
		for a := n.Addr(); n.Contains(a); a = netipx.RangeOfPrefix(netip.PrefixFrom(a, bits)).To().Next() {
			ret = append(ret, netip.PrefixFrom(a, bits))
		}
		return ret
	}

	const reason = " (the main tailnet has its own route)"
	for _, tt := range []struct {
		name string
		// Routes in the table of slot 0, and what slots 1 and 2 get from
		// their control servers.
		slot0        string
		slot1, slot2 []netip.Prefix
		want         map[string]string // from an address to the interface that it's behind
		wantStatus   []string          // of slot 1
	}{
		{
			name:  "none",
			slot1: prefixes("10.0.0.0/8", "fd07::/16"),
			slot2: prefixes("10.5.0.0/16", "172.20.0.0/16", "fd07:5::/32", "fd20::/16"),
			want: map[string]string{
				"10.7.1.1": "tailscale1", "10.5.1.1": "tailscale1", "172.20.1.1": "tailscale2", "192.168.1.9": "lan0", "8.8.8.8": "lan0",
				"fd07:7::1": "tailscale1", "fd07:5::1": "tailscale1", "fd20::1": "tailscale2", "fd19:1::9": "lan0", "2001:db8::1": "lan0",
			},
		},
		{
			name:  "narrower",
			slot0: "10.7.0.0/16 fd07:7::/32",
			slot1: prefixes("10.0.0.0/8", "fd07::/16"),
			slot2: prefixes("10.5.0.0/16", "172.20.0.0/16", "fd07:5::/32", "fd20::/16"),
			want: map[string]string{
				"10.7.1.1": "tailscale0", "10.5.1.1": "tailscale1", "172.20.1.1": "tailscale2", "10.8.1.1": "tailscale1",
				"fd07:7::1": "tailscale0", "fd07:5::1": "tailscale1", "fd20::1": "tailscale2", "fd07:8::1": "tailscale1",
			},
		},
		{
			name:  "equal",
			slot0: "10.0.0.0/8 fd07::/16",
			slot1: prefixes("10.0.0.0/8", "fd07::/16"),
			slot2: prefixes("10.5.0.0/16", "172.20.0.0/16", "fd07:5::/32", "fd20::/16"),
			want: map[string]string{
				"10.7.1.1": "tailscale0", "10.5.1.1": "tailscale0", "172.20.1.1": "tailscale2",
				"fd07:7::1": "tailscale0", "fd07:5::1": "tailscale0", "fd20::1": "tailscale2",
			},
			wantStatus: []string{"10.0.0.0/8" + reason, "fd07::/16" + reason},
		},
		{
			name:  "wider",
			slot0: "10.0.0.0/8 fc00::/7",
			slot1: prefixes("10.7.0.0/16", "192.168.0.0/16", "fd07:7::/32", "2001:db8:7::/48"),
			want: map[string]string{
				"10.7.1.1": "tailscale0", "192.168.7.1": "tailscale1", "192.168.1.9": "lan0",
				"fd07:7::1": "tailscale0", "2001:db8:7::1": "tailscale1",
			},
			wantStatus: []string{"10.7.0.0/16" + reason, "fd07:7::/32" + reason},
		},
		{
			name:  "halves",
			slot0: "10.7.0.0/16 fd07:7::/32",
			slot1: prefixes("10.7.0.0/17", "10.7.128.0/17", "fd07:7::/33", "fd07:7:8000::/33"),
			want: map[string]string{
				"10.7.1.1": "tailscale0", "10.7.129.1": "tailscale0", "fd07:7::1": "tailscale0", "fd07:7:8000::1": "tailscale0",
			},
			wantStatus: []string{"10.7.0.0/17" + reason, "10.7.128.0/17" + reason, "fd07:7::/33" + reason, "fd07:7:8000::/33" + reason},
		},
		{
			name:  "many-small-ones",
			slot0: "10.7.0.0/16 fd07:7::/32",
			slot1: slices.Concat(manyIn("10.7.0.0/16", 24), manyIn("fd07:7::/32", 40), prefixes("10.7.1.1/32", "fd07:7::1/128")),
			want: map[string]string{
				"10.7.1.1": "tailscale0", "10.7.255.1": "tailscale0", "fd07:7::1": "tailscale0", "fd07:7:ff00::1": "tailscale0",
			},
			wantStatus: []string{"10.7.0.0/24" + reason, " more"},
		},
		{
			// Slot 0's exit node also gets the traffic to the LAN, slot 1 or not.
			name:  "exit-node",
			slot0: "default 10.7.0.0/16 fd07:7::/32",
			slot1: prefixes("10.0.0.0/8", "192.168.0.0/16", "fd07::/16", "fd19::/16"),
			want: map[string]string{
				"10.5.1.1": "tailscale1", "10.7.1.1": "tailscale0", "192.168.1.9": "tailscale0", "192.168.2.9": "tailscale1", "8.8.8.8": "tailscale0",
				"fd07:5::1": "tailscale1", "fd07:7::1": "tailscale0", "fd19:1::9": "tailscale0", "fd19:2::9": "tailscale1", "2001:db8::1": "tailscale0",
			},
		},
		{
			name:  "exit-node-in-halves",
			slot0: "0.0.0.0/1 128.0.0.0/1 ::/1 8000::/1",
			slot1: prefixes("10.0.0.0/8", "fd07::/16"),
			want:  map[string]string{"10.5.1.1": "tailscale1", "8.8.8.8": "tailscale0", "fd07:5::1": "tailscale1", "2001:db8::1": "tailscale0"},
		},
		{
			name:  "exit-node-with-LAN-access",
			slot0: "default throw=192.168.1.0/24 throw=fd19:1::/64",
			slot1: prefixes("10.0.0.0/8", "192.168.0.0/16", "192.168.1.0/25", "fd07::/16", "fd19::/16"),
			want: map[string]string{
				"10.5.1.1": "tailscale1", "192.168.1.9": "lan0", "192.168.2.9": "tailscale1", "8.8.8.8": "tailscale0",
				"fd07:5::1": "tailscale1", "fd19:1::9": "lan0", "fd19:2::9": "tailscale1", "2001:db8::1": "tailscale0",
			},
			wantStatus: []string{"192.168.1.0/25 (this host has its own route)"},
		},
	} {
		// In one order, slot 0 has its routes first, and in the other, it gets
		// them while the slots run.
		for _, order := range []string{"before", "after"} {
			t.Run(tt.name+"-"+order, func(t *testing.T) {
				setSlots := func() {
					for r, routes := range map[*slotRouter][]netip.Prefix{r1: tt.slot1, r2: tt.slot2} {
						if err := r.Set(&router.Config{LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"), Routes: routes}); err != nil {
							t.Fatal(err)
						}
					}
				}
				if order == "after" {
					setSlots()
				}
				for p := range strings.FieldsSeq(tt.slot0) {
					dst, isThrow := strings.CutPrefix(p, "throw=")
					switch {
					case isThrow:
						ip(t, "route add throw "+dst+" table 52")
					case p == "default":
						ip(t, "-4 route add default dev tailscale0 table 52\n -6 route add default dev tailscale0 table 52")
					default:
						ip(t, "route add "+p+" dev tailscale0 table 52")
					}
				}
				if tt.slot0 != "" {
					defer ip(t, "-4 route flush table 52\n -6 route flush table 52")
				}
				if order == "before" {
					setSlots()
				}
				if err := tstest.WaitFor(5*time.Second, func() error {
					for dst, want := range tt.want {
						if got := ip(t, "route get "+dst); !strings.Contains(got, " dev "+want+" ") {
							return fmt.Errorf("%s goes elsewhere than to %s: %s", dst, want, got)
						}
					}
					r1.mu.Lock()
					defer r1.mu.Unlock()
					status := strings.Join(r1.health.Strings(), "\n")
					for _, want := range tt.wantStatus {
						if !strings.Contains(status, want) {
							return fmt.Errorf("status shows %q; want %q", status, want)
						}
					}
					if len(tt.wantStatus) == 0 && status != "" {
						return fmt.Errorf("status shows %q; want nothing", status)
					}
					return nil
				}); err != nil {
					t.Errorf("%v\n%s", err, hostPolicy(t))
				}
			})
		}
	}
}

// TestSlotRouterFailsClosed checks that nothing gets into the slot when the router
// can't restore what keeps other traffic out, and that it goes on trying.
func TestSlotRouterFailsClosed(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addOthersPolicy(t)
	ip(t, `
		link add lan0 type dummy
		link set lan0 addrgenmode none up`)
	r, _ := newTestSlotRouter(t)
	var failing atomic.Pointer[func(netlink.Message) bool]
	rtnlFault = func(m netlink.Message) error {
		if f := failing.Load(); f != nil && (*f)(m) {
			return errors.New("made to fail")
		}
		return nil
	}
	defer func() {
		r.Close()
		rtnlFault = nil
	}()
	cfg := &router.Config{
		LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"),
		Routes:     prefixes("10.0.0.0/8", "fd00:1::/32"),
	}
	if err := errors.Join(r.Up(), r.Set(cfg)); err != nil {
		t.Fatal(err)
	}
	normal := slotPolicy(t)

	hasLookup := func(flag string) bool {
		return strings.Contains(ip(t, flag+" -N -d rule show pref 4001"), " proto 2")
	}
	for i, tt := range []struct {
		what, cmd, undo string
		flag, otherFlag string
		fails           func(netlink.Message) bool
	}{
		{"IPv4 guard", "-4 rule del pref 3901", "", "-4", "-6",
			func(m netlink.Message) bool { return m.Header.Type == unix.RTM_NEWRULE && m.Data[0] == unix.AF_INET }},
		{"IPv6 guard", "-6 rule del pref 3901", "", "-6", "-4",
			func(m netlink.Message) bool { return m.Header.Type == unix.RTM_NEWRULE && m.Data[0] == unix.AF_INET6 }},
		{"IPv4 throw route", "addr add 10.1.0.1/16 dev lan0", "addr del 10.1.0.1/16 dev lan0", "-4", "-6",
			func(m netlink.Message) bool { return m.Header.Type == unix.RTM_NEWROUTE && m.Data[0] == unix.AF_INET }},
		{"IPv6 throw route", "-6 addr add fd00:1:1::1/64 dev lan0 nodad", "-6 addr del fd00:1:1::1/64 dev lan0", "-6", "-4",
			func(m netlink.Message) bool { return m.Header.Type == unix.RTM_NEWROUTE && m.Data[0] == unix.AF_INET6 }},
	} {
		time.Sleep(settle)
		failing.Store(&tt.fails)
		ip(t, tt.cmd)
		if err := tstest.WaitFor(2*time.Second, func() error {
			if hasLookup(tt.flag) {
				return errors.New("traffic still gets into the slot")
			}
			if r.health.RouterHealth() == nil {
				return errors.New("the problem isn't reported")
			}
			return nil
		}); err != nil {
			t.Errorf("without the %s: %v", tt.what, err)
		}
		if !hasLookup(tt.otherFlag) {
			t.Errorf("without the %s: the other IP version doesn't work either", tt.what)
		}
		time.Sleep(settle) // Nothing else happens that could make it try.
		failing.Store(nil)
		if i > 0 {
			// Once is enough to show that it tries again by itself.
			r.checkSoon()
		}
		if err := tstest.WaitFor(2*slotRetryDelay, func() error {
			checkSlotSafe(t, "after restoring the "+tt.what)
			if !hasLookup(tt.flag) {
				return errors.New("traffic still doesn't get into the slot")
			}
			return r.health.RouterHealth()
		}); err != nil {
			t.Errorf("after restoring the %s: %v", tt.what, err)
		}
		if tt.undo != "" {
			ip(t, tt.undo)
		}
	}

	// The engine doesn't try again after an error, and reports it until told
	// otherwise.
	time.Sleep(settle)
	fails := func(netlink.Message) bool { return true }
	failing.Store(&fails)
	err := r.Set(cfg)
	failing.Store(nil)
	if err == nil {
		t.Error("a change failed, but Set returned no error")
	}
	r.health.SetRouterHealth(err)
	if err := tstest.WaitFor(2*slotRetryDelay, func() error {
		if got := slotPolicy(t); got != normal {
			return fmt.Errorf("rules and routes:\n%s\nwant:\n%s", got, normal)
		}
		return r.health.RouterHealth()
	}); err != nil {
		t.Errorf("after a failure in Set: %v", err)
	}
}

// settle is enough time for a router to finish what earlier changes caused.
const settle = 100 * time.Millisecond

func TestSlotRouterWithoutIPv6(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	sysctl(t, "ipv6/conf/all/disable_ipv6", "1")
	sysctl(t, "ipv6/conf/default/disable_ipv6", "1")
	r, _ := newTestSlotRouter(t)
	if err := r.Up(); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(&router.Config{
		LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"),
		Routes:     prefixes("10.0.0.0/8", "fd00:1::/32"),
	}); err != nil {
		t.Errorf("with IPv6 turned off: %v", err)
	}
	if got, want := slotAddresses(t, "tailscale1"), []string{"240.0.1.1/32"}; !slices.Equal(got, want) {
		t.Errorf("got addresses %q; want %q", got, want)
	}
	if got := slotPolicy(t); !strings.Contains(got, "10.0.0.0/8 dev tailscale1") {
		t.Errorf("got rules and routes:\n%s\nwant some for IPv4", got)
	}
}

// checkSlotSafe checks what must be true of slot 1's rules and routes at any time,
// even in the middle of a change: traffic only gets there if the main tailnet's
// peers are kept out, and if the host's own networks stay local.
func checkSlotSafe(t *testing.T, what string) {
	t.Helper()
	conn, err := dialRTNL()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		rules, err := conn.list(unix.RTM_GETRULE, family)
		if err != nil {
			t.Fatal(err)
		}
		has := map[uint32]bool{}
		for _, o := range rules {
			if o.num(unix.FRA_PROTOCOL) == unix.RTPROT_KERNEL {
				has[o.num(unix.FRA_PRIORITY)] = true
			}
		}
		if !has[4001] {
			continue // Nothing gets into the slot.
		}
		if !has[3901] || !has[4101] {
			t.Errorf("%s: %s has the lookup rule, but guard is %v and its target is %v", what, ipVersion(family), has[3901], has[4101])
		}
		routes, err := conn.list(unix.RTM_GETROUTE, family)
		if err != nil {
			t.Fatal(err)
		}
		var accepted, throw, host []netip.Prefix
		for _, o := range routes {
			dst, ok := netip.AddrFromSlice(o.attrs[unix.RTA_DST])
			if !ok {
				continue
			}
			p := netip.PrefixFrom(dst, int(o.data[1]))
			switch o.num(unix.RTA_TABLE) {
			case 4001:
				if o.data[7] == unix.RTN_THROW {
					throw = append(throw, p)
				} else {
					accepted = append(accepted, p)
				}
			case unix.RT_TABLE_MAIN:
				host = append(host, p)
			}
		}
		for _, h := range host {
			for _, a := range accepted {
				if contains(a, h) && !slices.Contains(throw, h) && !tsaddr.Slot(1).IPv6Range().Contains(h.Addr()) {
					t.Errorf("%s: the host's own network %v is routed to the slot, by %v", what, h, a)
				}
			}
		}
	}
}

// TestSlotRouterFailures makes each change that the router asks for fail, once
// alone and once with all after it, as if tailscaled had been killed there.
func TestSlotRouterFailures(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addOthersPolicy(t)
	ip(t, `
		link add lan0 type dummy
		link set lan0 addrgenmode none up
		addr add 10.1.0.1/16 dev lan0
		addr add 172.16.1.1/24 dev lan0
		-6 addr add fd00:1:1::1/64 dev lan0 nodad
		-6 addr add fd00:2:1::1/64 dev lan0 nodad`)
	dev := tstun.NewSlotDevice(t.Logf, 1, newTestTUN(t, "tailscale1"))
	before := hostPolicy(t)
	a := &router.Config{
		LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"),
		Routes:     prefixes("10.0.0.0/8", "fd00:1::/32"),
	}
	b := &router.Config{
		LocalAddrs: prefixes("100.64.1.9/32", "fd7a:115c:a1e0::1:9/128"),
		Routes:     prefixes("10.0.0.0/15", "172.16.0.0/12", "fd00:1::/40", "fd00:2::/32"),
	}
	state := func() string {
		return slotPolicy(t) + strings.Join(slotAddresses(t, "tailscale1"), "\n")
	}

	// run does all that a router does in its life. It returns the number of
	// changes that the router asked for, and the state after each step.
	run := func(failAt int32, andLater bool, want []string) (changes int32, states []string) {
		what := fmt.Sprintf("change %d fails", failAt)
		if andLater {
			what = fmt.Sprintf("changes from %d on fail", failAt)
		}
		var n atomic.Int32
		rtnlFault = func(m netlink.Message) error {
			// The router's own goroutine checks things at any time. Count
			// only what the test does, so that each number always means
			// the same change.
			if bytes.Contains(debug.Stack(), []byte(").watch(")) {
				if andLater && n.Load() >= failAt {
					return errors.New("made to fail, too")
				}
				return nil
			}
			i := n.Add(1)
			checkSlotSafe(t, fmt.Sprintf("%s: before change %d", what, i))
			if i == failAt || andLater && i > failAt {
				return errors.New("made to fail")
			}
			return nil
		}
		r := newTestSlotRouterFor(t, 1, dev)
		r.logf = logger.Discard
		defer func() {
			r.Close()
			rtnlFault = nil
			checkSlotSafe(t, what+": at the end")
		}()

		err := r.Up()
		checkSlotSafe(t, what+": after Up")
		if err != nil {
			if n.Load() < failAt {
				t.Errorf("%s: Up: %v", what, err)
			}
			// tailscaled doesn't start then.
			if got := slotPolicy(t); got != "" && !andLater {
				t.Errorf("%s: after Up failed, rules and routes:\n%s\nwant none", what, got)
			}
			return n.Load(), nil
		}
		for i, cfg := range []*router.Config{nil, a, b, a, nil} {
			before := n.Load()
			err := r.Set(cfg)
			checkSlotSafe(t, fmt.Sprintf("%s: after Set %d", what, i))
			if failed := before < failAt && failAt <= n.Load() || andLater && failAt <= n.Load(); (err != nil) != failed {
				t.Errorf("%s: Set %d returned error %v", what, i, err)
			}
			got := state()
			if want != nil && !(andLater && n.Load() >= failAt) {
				// The router tries again by itself.
				if err := tstest.WaitFor(5*time.Second, func() error {
					if got = state(); got != want[i] {
						return fmt.Errorf("%s: after Set %d:\n%s\nwant:\n%s", what, i, got, want[i])
					}
					return nil
				}); err != nil {
					t.Error(err)
				}
			}
			states = append(states, got)
		}
		err = r.Close()
		if failed := n.Load() >= failAt; (err != nil) != failed && (andLater || err != nil) {
			t.Errorf("%s: Close returned error %v", what, err)
		}
		return n.Load(), states
	}

	total, want := run(1<<30, false, nil)
	if got := hostPolicy(t); got != before {
		t.Fatalf("after closing, rules and routes:\n%s\nwant:\n%s", got, before)
	}
	t.Logf("%d changes", total)
	for failAt := int32(1); failAt <= total && !t.Failed(); failAt++ {
		for _, andLater := range []bool{false, true} {
			run(failAt, andLater, want)
			// The next tailscaled has the same interface, if that is a
			// persistent one, and has to clear up.
			run(1<<30, false, want)
			if got := hostPolicy(t); got != before {
				t.Fatalf("change %d fails, and later ones %v: the next tailscaled leaves rules and routes:\n%s\nwant:\n%s", failAt, andLater, got, before)
			}
		}
	}
}
