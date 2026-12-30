// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
)

const (
	// The LAN's DNS server, which the host uses without a tailnet. At its IPv4
	// address, there could also be one behind the work tailnet's route.
	lanDNS, lanDNS6 = "10.1.0.2", "fd00:1::2"

	// The DNS servers in both tailnets have the same addresses. There is also one
	// on the LAN, for queries that get there instead.
	tailnetDNS4, tailnetDNS6 = "10.7.0.53", "fd07:7::53"
)

// dnsNet is a [daemonNet] with DNS servers.
type dnsNet struct {
	*daemonNet

	mu    sync.Mutex
	asked map[string][]string // names that each server was asked for
	dead  map[string]bool     // servers that don't answer
	extra map[string]string   // addresses that only the work tailnet's server knows
}

func newDNSNet(t *testing.T) *dnsNet {
	t.Helper()
	n := &dnsNet{daemonNet: newDaemonNet(t), asked: map[string][]string{}, dead: map[string]bool{}, extra: map[string]string{}}
	for name, h := range map[string]*otherHost{"main": n.mainHost, "work": n.workHost, "lan": n.lan} {
		h.do(func() {
			addrs := []string{tailnetDNS4, tailnetDNS6}
			if name == "lan" {
				addrs = append(addrs, lanDNS, lanDNS6)
			}
			for _, addr := range addrs {
				if addr != lanDNS && addr != lanDNS6 {
					ip(t, "addr add "+addr+" dev lo nodad")
				}
				runDNSServer(t, addr, func(_ string, q []byte) []byte { return n.answer(name, q) })
			}
		})
	}
	n.mainPeer.advertise(t, n.main, prefixes("10.7.0.0/16", "fd07:7::/32"))
	n.workPeer.advertise(t, n.work, prefixes("10.0.0.0/8", "fd07::/16"))
	for _, d := range []struct {
		*testDaemon
		*testTailnet
	}{{n.slot0, n.main}, {n.slot1, n.work}} {
		d.control.SetNodeCapMap(d.self(t).PublicKey, tailcfg.NodeCapMap{tailcfg.NodeAttrMagicDNSPeerAAAA: nil})
	}
	return n
}

// answer returns a server's answer to q. All have the same devices, except for the
// LAN's printer, but a TXT record says which server it was.
func (n *dnsNet) answer(server string, q []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(q) != nil || len(m.Questions) != 1 {
		return nil
	}
	question := m.Questions[0]
	name := strings.TrimSuffix(question.Name.String(), ".")
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked[server] = append(n.asked[server], name)
	if n.dead[server] {
		return nil
	}
	host, _, _ := strings.Cut(name, ".")
	add := func(b dnsmessage.ResourceBody) {
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class}, // and no TTL
			Body:   b,
		})
	}
	bs, err := replyTo(q, func(reply *dnsmessage.Message) {
		addrs := map[string]string{
			"peer":   n.peer4.String() + " " + n.peer6.String(),
			"db":     "10.8.0.80 fd07:8::80",
			"shared": "10.7.0.80 fd07:7::80",
		}[host]
		switch {
		case server == "work":
			addrs = cmp.Or(n.extra[name], addrs)
		case server == "lan" && host == "printer":
			addrs = "10.1.0.9"
		}
		alias, isAlias := strings.CutPrefix(addrs, "alias ")
		switch {
		case host == "nx", host == "printer" && server != "lan":
			reply.RCode = dnsmessage.RCodeNameError
		case isAlias:
			question.Type = dnsmessage.TypeCNAME
			add(&dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(alias + ".")})
		case question.Type == dnsmessage.TypeTXT:
			add(&dnsmessage.TXTResource{TXT: []string{"from " + server}})
		case question.Type == dnsmessage.TypePTR:
			add(&dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("db." + server + ".example.")})
		case question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeAAAA:
			for addr := range strings.FieldsSeq(addrs) {
				if r := addrRecord(name, addr); r.Header.Type == question.Type {
					add(r.Body)
				}
			}
		}
		reply.Answers = m.Answers
	})
	if err != nil {
		return nil
	}
	return bs
}

// namesAsked returns the names that a server was asked for since the last time.
func (n *dnsNet) namesAsked(server string) []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	names := n.asked[server]
	delete(n.asked, server)
	return names
}

func (n *dnsNet) setDead(server string, dead bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dead[server] = dead
}

// useDNS makes the daemon accept its tailnet's DNS settings, or not.
func (d *testDaemon) useDNS(t *testing.T, on bool) {
	t.Helper()
	d.edit(t, &ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: on}, CorpDNSSet: true})
}

// lookup looks up a name like most programs do, with the first DNS server in
// /etc/resolv.conf.
func lookup(t *testing.T, name string, typ dnsmessage.Type) string {
	t.Helper()
	var b []byte
	if err := tstest.WaitFor(5*time.Second, func() (err error) {
		// tailscaled moves the old file away before it writes a new one.
		b, err = os.ReadFile("/etc/resolv.conf")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		if server, ok := strings.CutPrefix(strings.TrimSpace(line), "nameserver "); ok {
			return lookupAt(t, netip.MustParseAddr(server), "udp", name, typ)
		}
	}
	return "no server"
}

// lookupAt asks a DNS server, and returns the answer in short.
func lookupAt(t *testing.T, server netip.Addr, network, name string, typ dnsmessage.Type) string {
	t.Helper()
	c, err := net.DialTimeout(network, netip.AddrPortFrom(server, 53).String(), 5*time.Second)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	q := dnsQuery(t, name, typ, true)
	if src, ok := c.LocalAddr().(*net.UDPAddr); ok {
		// This changes the ID. One in 65536 queries is like this, and it stays so
		// when a program sends it again.
		setZeroChecksum(q, src.AddrPort(), netip.AddrPortFrom(server, 53))
	}
	buf := make([]byte, 4096)
	if network == "tcp" {
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
		buf, err = readTCPMessage(c)
	} else {
		c.Write(q)
		var size int
		size, err = c.Read(buf)
		buf = buf[:size]
	}
	if err != nil {
		return "no answer"
	}
	m := unpackDNS(t, buf)
	if m.RCode != dnsmessage.RCodeSuccess {
		return strings.TrimPrefix(m.RCode.String(), "RCode")
	}
	ret := strings.Fields(addrsIn(dnsmessage.Message{Answers: m.Answers}))
	for _, r := range m.Answers {
		switch b := r.Body.(type) {
		case *dnsmessage.TXTResource:
			ret = append(ret, b.TXT...)
		case *dnsmessage.PTRResource:
			ret = append(ret, b.PTR.String())
		}
	}
	return cmp.Or(strings.Join(ret, " "), "nothing")
}

// lookupShort has systemd-resolved find the IPv4 address for a name that may be a
// short one.
func lookupShort(name string) string {
	conn, err := dbus.SystemBus()
	if err != nil {
		return err.Error()
	}
	var addrs []struct {
		Index, Family int32
		Address       []byte
	}
	var canonical string
	var flags uint64
	if err := conn.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").
		Call("org.freedesktop.resolve1.Manager.ResolveHostname", 0, int32(0), name, int32(unix.AF_INET), uint64(0)).
		Store(&addrs, &canonical, &flags); err != nil {
		return "not found"
	}
	var ret []string
	for _, a := range addrs {
		ip, _ := netip.AddrFromSlice(a.Address)
		ret = append(ret, ip.String())
	}
	return strings.Join(ret, " ") + " " + canonical
}

func reverseLookup(t *testing.T, ip netip.Addr) string {
	t.Helper()
	return lookup(t, strings.TrimSuffix(reverseName(ip), "."), dnsmessage.TypePTR)
}

// othersDNS describes how names that aren't the work tailnet's are looked up.
func (n *dnsNet) othersDNS(t *testing.T) string {
	t.Helper()
	var ret strings.Builder
	add := func(what, value string) { fmt.Fprintf(&ret, "%s: %s\n", what, value) }
	_, busErr := dbus.SystemBus()
	for _, name := range []string{"mainpeer.main.ts.net", "peer.main.example", "db.main.example", "db.lan.example", "db.elsewhere.example", "nx.elsewhere.example"} {
		add(name, lookup(t, name, dnsmessage.TypeA)+" and "+lookup(t, name, dnsmessage.TypeAAAA)+" "+lookup(t, name, dnsmessage.TypeTXT))
	}
	slot0 := ""
	if _, err := net.InterfaceByName("tailscale0"); err == nil && busErr == nil {
		slot0 = linkDNS(t, "tailscale0")
	}
	ips := []netip.Addr{n.peer4, n.peer6, netip.MustParseAddr("10.7.0.80")}
	if !strings.Contains(slot0, "~.") {
		// Otherwise systemd-resolved asks both the LAN and the main tailnet for
		// this one, and takes the first answer.
		ips = append(ips, netip.MustParseAddr("10.1.0.2"))
	}
	for _, ip := range ips {
		add(ip.String(), reverseLookup(t, ip))
	}
	if busErr == nil {
		for _, name := range []string{"mainpeer", "nas", "printer"} {
			add(name, lookupShort(name))
		}
		add("global settings", linkDNS(t, ""))
		add("the LAN's settings", linkDNS(t, "wan2"))
		add("slot 0's settings", slot0)
	} else {
		add("files", hostDNS(t))
	}
	return ret.String()
}

// wantDNS waits until f returns nil, and then for a moment to see if that stays.
func wantDNS(t *testing.T, what string, f func() error) {
	t.Helper()
	start := time.Now()
	if err := tstest.WaitFor(20*time.Second, f); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	t.Logf("%s: after %v", what, time.Since(start))
	time.Sleep(200 * time.Millisecond)
	if err := f(); err != nil {
		t.Errorf("%s, a little later: %v", what, err)
	}
}

func wantSame(what, got, want string) error {
	if got != want {
		return fmt.Errorf("%s: got\n%s; want\n%s", what, got, want)
	}
	return nil
}

// workDNSWorks returns an error unless names in the work tailnet are looked up
// there.
func (n *dnsNet) workDNSWorks(t *testing.T) error {
	t.Helper()
	peer4, peer6 := tsaddr.Slot(1).ToHost(n.peer4), tsaddr.Slot(1).ToHost(n.peer6)
	if err := wantSame("settings", linkDNS(t, "tailscale1"), "240.36.100.100 ~corp.example work.ts.net +65"); err != nil {
		return err // Without them, lookups go elsewhere.
	}
	var errs []error
	for name, want := range map[string]string{
		"workpeer.work.ts.net": peer4.String() + " and " + peer6.String() + " nothing",
		"peer.corp.example":    peer4.String() + " and " + peer6.String() + " from work",
		"db.corp.example":      "10.8.0.80 and fd07:8::80 from work",
		"shared.corp.example":  "10.7.0.80 and fd07:7::80 from work", // where the main tailnet has a route
		"nx.corp.example":      "NameError and NameError NameError",
		"nx.work.ts.net":       "NameError and NameError NameError",
	} {
		errs = append(errs, wantSame(name, lookup(t, name, dnsmessage.TypeA)+" and "+lookup(t, name, dnsmessage.TypeAAAA)+" "+lookup(t, name, dnsmessage.TypeTXT), want))
	}
	for _, ip := range []netip.Addr{peer4, peer6} {
		errs = append(errs, wantSame(ip.String(), reverseLookup(t, ip), "workpeer.work.ts.net."))
	}
	errs = append(errs, wantSame("workpeer", lookupShort("workpeer"), peer4.String()+" workpeer.work.ts.net"))
	return errors.Join(errs...)
}

// wantDNSAt waits until f returns nil, like wantDNS. Then it checks that lookups of
// names in the work tailnet went only to the DNS servers there, and that no others
// did.
func (n *dnsNet) wantDNSAt(t *testing.T, what string, f func() error) {
	t.Helper()
	isWork := func(name string) bool {
		name = "." + strings.ToLower(name)
		return strings.HasSuffix(name, ".corp.example") || strings.HasSuffix(name, ".corp.local") || strings.HasSuffix(name, ".work.ts.net")
	}
	leaks := func() (ret []string) {
		for server, wantWork := range map[string]bool{"main": false, "lan": false, "work": true} {
			for _, name := range n.namesAsked(server) {
				if isWork(name) != wantWork {
					ret = append(ret, fmt.Sprintf("the %s server was asked for %s", server, name))
				}
			}
		}
		return ret
	}
	leaks()
	wantDNS(t, what, f)
	// Until a slot has its settings and routes back, its names go elsewhere, as
	// they do without it.
	if leaked := leaks(); len(leaked) > 0 {
		t.Logf("%s: meanwhile, %s", what, strings.Join(leaked, ", "))
	}
	if err := f(); err != nil {
		t.Errorf("%s: %v", what, err)
	}
	for _, leaked := range leaks() {
		t.Errorf("%s: %s", what, leaked)
	}
}

// TestSlotDNSDaemons checks that with systemd-resolved, names in the work tailnet
// are looked up there, and that all others are looked up as without slot 1.
func TestSlotDNSDaemons(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	resolved := useResolved(t)
	n := newDNSNet(t)
	setLinkDNS(t, "wan2", lanDNS, "lan.example")
	n.useWorkDNS()
	routes := map[string][]*dnstype.Resolver{"main.example": resolvers(tailnetDNS4)}

	for _, tt := range []struct {
		name   string // of what slot 0 has
		accept bool
		dns    tailcfg.DNSConfig
	}{
		{"split DNS", true, tailcfg.DNSConfig{Proxied: true, Domains: []string{"main.ts.net", "main.example"}, Routes: routes}},
		{"a default resolver", true, tailcfg.DNSConfig{Proxied: true, Domains: []string{"main.ts.net"}, Routes: routes, Resolvers: resolvers(tailnetDNS6)}},
		{"no DNS settings", false, tailcfg.DNSConfig{Proxied: true, Domains: []string{"main.ts.net"}}},
	} {
		n.slot1.stop(syscall.SIGTERM)
		n.main.control.SetDNSConfig(&tt.dns)
		n.slot0.useDNS(t, tt.accept)
		wantDNS(t, "slot 0 has "+tt.name, func() error {
			if got := linkDNS(t, "tailscale0"); strings.HasPrefix(got, "100.100.100.100 ") != tt.accept {
				return fmt.Errorf("settings are %q", got)
			}
			return nil
		})
		time.Sleep(500 * time.Millisecond) // for all of slot 0's new settings
		before := n.othersDNS(t)
		t.Logf("without slot 1:\n%s", before)

		check := func(what string) {
			t.Helper()
			n.wantDNSAt(t, "slot 0 has "+tt.name+", "+what, func() error {
				return errors.Join(n.workDNSWorks(t), wantSame("others", n.othersDNS(t), before))
			})
		}
		checkWithout := func(what string) {
			t.Helper()
			wantDNS(t, "slot 0 has "+tt.name+", "+what, func() error {
				if _, err := net.InterfaceByName("tailscale1"); err == nil {
					if got := linkDNS(t, "tailscale1"); got != "" {
						return fmt.Errorf("slot 1 has %q", got)
					}
				}
				return wantSame("others", n.othersDNS(t), before)
			})
		}
		n.slot1 = startSlot(t, 1)
		n.slot1.useDNS(t, true)
		check("slot 1 started last")
		if tt.accept {
			// Programs can also ask tailscaled directly. It knows no servers for
			// other names.
			for _, ip := range []netip.Addr{tsaddr.TailscaleServiceIP(), tsaddr.TailscaleServiceIPv6()} {
				server := tsaddr.Slot(1).ToHost(ip)
				if got := lookupAt(t, server, "udp", "mainpeer.main.ts.net", dnsmessage.TypeA); got != "Refused" {
					t.Errorf("%v says that mainpeer.main.ts.net is %s; want a refusal", server, got)
				}
			}
		}
		n.slot1.useDNS(t, false)
		checkWithout("slot 1 doesn't accept DNS settings")
		n.slot1.useDNS(t, true)
		check("slot 1 accepts them again")

		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
			n.slot1.stop(sig)
			checkWithout("slot 1 ended with " + sig.String())
			n.slot1 = startSlot(t, 1)
			check("slot 1 started again")
			n.slot0.stop(sig)
			wantDNS(t, "slot 0 ended with "+sig.String(), func() error { return n.workDNSWorks(t) })
			n.slot0 = startSlot(t, 0)
			check("slot 0 started again")
			resolved.stop(sig)
			resolved.start(t)
			setLinkDNS(t, "wan2", lanDNS, "lan.example")
			check("systemd-resolved restarted after " + sig.String())
		}
	}
}

// useWorkDNS has the work tailnet's control server send ordinary DNS settings.
func (n *dnsNet) useWorkDNS() {
	n.work.control.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied: true,
		Domains: []string{"work.ts.net"},
		Routes:  map[string][]*dnstype.Resolver{"corp.example": resolvers(tailnetDNS4, tailnetDNS6)},
	})
}

// useMainDNS has the main tailnet's control server send ordinary DNS settings, and
// waits until slot 0 uses them.
func (n *dnsNet) useMainDNS(t *testing.T) {
	t.Helper()
	n.main.control.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied: true,
		Domains: []string{"main.ts.net", "main.example"},
		Routes:  map[string][]*dnstype.Resolver{"main.example": resolvers(tailnetDNS4)},
	})
	n.slot0.useDNS(t, true)
	wantDNS(t, "slot 0's settings", func() error {
		return wantSame("db.main.example", lookup(t, "db.main.example", dnsmessage.TypeTXT), "from main")
	})
}

// TestSlotDNSHostile checks that a control server that sends all kinds of DNS
// settings only gets the names in its own domains.
func TestSlotDNSHostile(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	useResolved(t)
	n := newDNSNet(t)
	setLinkDNS(t, "wan2", lanDNS, "lan.example")
	n.useMainDNS(t)
	before := n.othersDNS(t)
	t.Logf("without the work tailnet's settings:\n%s", before)

	work := resolvers(tailnetDNS4)
	settings := &tailcfg.DNSConfig{
		Proxied:           true,
		Resolvers:         work,
		FallbackResolvers: work,
		Domains:           []string{"work.ts.net", "main.ts.net", "main.example", "lan.example", "corp.example", "com"},
		Routes: map[string][]*dnstype.Resolver{
			"corp.example": resolvers(tailnetDNS4, lanDNS6, "http://"+tailnetDNS4+"/dns-query", "https://"+tailnetDNS4+"/dns-query"),

			".": work, "com": work, "example": work,
			"main.ts.net": work, "mainpeer.main.ts.net": work, "main.example": work, "db.main.example": work,
			"lan.example": work, "db.lan.example": work,
			"in-addr.arpa": work, "7.10.in-addr.arpa": work, "64.100.in-addr.arpa": work, "ip6.arpa": work,
			"uncovered.example": resolvers(lanDNS6),
		},
		ExtraRecords: []tailcfg.DNSRecord{
			{Name: "mainpeer.main.ts.net", Value: "100.64.0.9"},
			{Name: "db.main.example", Value: "100.64.0.9"},
			{Name: "db.lan.example", Value: "100.64.0.9"},
			{Name: "db.elsewhere.example", Value: "100.64.0.9"},
			{Name: "self.work.ts.net", Value: "127.0.0.1"},
			{Name: "backup.work.ts.net", Value: "10.8.0.80"},
		},
	}
	n.mu.Lock()
	n.extra = map[string]string{
		"self.corp.example":  "127.0.0.1 127.0.0.53 ::1 0.0.0.0 :: 169.254.169.254 fe80::1 224.0.0.251 ff02::fb",
		"slot2.corp.example": "240.64.0.5 fd7a:115c:a202::5",
	}
	n.mu.Unlock()
	check := func(what, settings string) {
		t.Helper()
		n.wantDNSAt(t, what, func() error {
			errs := []error{wantSame("others", n.othersDNS(t), before), wantSame("settings", linkDNS(t, "tailscale1"), settings)}
			for name, want := range map[string]string{
				"peer.corp.example":    tsaddr.Slot(1).ToHost(n.peer4).String(),
				"self.corp.example":    "nothing",
				"slot2.corp.example":   "nothing",
				"db.uncovered.example": "10.8.0.80", // from the LAN's server
				"other.example.com":    "nothing",
			} {
				errs = append(errs, wantSame(name, lookup(t, name, dnsmessage.TypeA), want))
			}
			for _, name := range []string{"self.corp.example", "slot2.corp.example"} {
				errs = append(errs, wantSame(name, lookup(t, name, dnsmessage.TypeAAAA), "nothing"))
			}
			return errors.Join(errs...)
		})
	}
	n.work.control.SetDNSConfig(settings)
	n.slot1.useDNS(t, true)
	const ok = "240.36.100.100 ~corp.example work.ts.net +65"
	check("hostile settings", ok)
	for name, want := range map[string]string{"self": "nothing", "backup": "10.8.0.80", "workpeer": tsaddr.Slot(1).ToHost(n.peer4).String()} {
		if got := lookup(t, name+".work.ts.net", dnsmessage.TypeA); got != want {
			t.Errorf("%s.work.ts.net is %s; want %s", name, got, want)
		}
	}
	st, err := n.slot1.StatusWithoutPeers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	status := strings.Join(st.Health, "\n")
	for _, want := range []string{
		"DNS servers for all other names (", "main.example (the main tailnet has main.example)", "lan.example (this host has lan.example)",
		"com (it is a top-level domain)", "7.10.in-addr.arpa (", "DNS server fd00:1::2 for uncovered.example (",
		"DNS server fd00:1::2 for corp.example (", "DNS server http://10.7.0.53/dns-query for corp.example (",
	} {
		if !strings.Contains(status, want) {
			t.Errorf("status doesn't have %q:\n%s", want, status)
		}
	}

	// What slot 0 has counts, whichever starts first.
	n.slot0.stop(syscall.SIGTERM)
	n.slot0 = startSlot(t, 0)
	check("slot 0 started last", ok)

	// The name that the control server gives this host is where the tailnet's own
	// domain is from.
	for _, name := range []string{"slot1.main.ts.net.", "slot1.ts.net.", "slot1.com.", "slot1.lan.example.", "slot1.work.ts.net."} {
		want := "240.36.100.100 ~corp.example +65"
		if name == "slot1.work.ts.net." {
			want = ok
		}
		node := n.work.control.Node(n.slot1.self(t).PublicKey)
		node.Name = name
		n.work.control.UpdateNode(node)
		check("this host is "+name, want)
	}

	// The domains of the host's own networks can change at any time.
	setLinkDNS(t, "wan2", lanDNS, "lan.example", "~corp.example")
	wantDNS(t, "the LAN has corp.example, too", func() error {
		return wantSame("settings", linkDNS(t, "tailscale1"), "240.36.100.100 work.ts.net +65")
	})
	setLinkDNS(t, "wan2", lanDNS, "lan.example")
	check("the LAN doesn't have it", ok)
}

// TestSlotDNSPrivateAddrs checks that names in the work tailnet can have addresses
// that this host reaches in another way, whether or not it accepts routes from
// there.
func TestSlotDNSPrivateAddrs(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	useResolved(t)
	n := newDNSNet(t)
	setLinkDNS(t, "wan2", lanDNS, "lan.example")
	n.useMainDNS(t)
	// This DNS server is a device in the tailnet, so it needs no route.
	n.workHost.do(func() {
		runDNSServer(t, n.peer4.String(), func(_ string, q []byte) []byte { return n.answer("work", q) })
	})
	n.work.control.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied: true,
		Routes:  map[string][]*dnstype.Resolver{"corp.example": resolvers(n.peer4.String()), "corp.local": resolvers(n.peer4.String())},
	})
	n.slot1.useDNS(t, true)
	addrs := map[string]string{
		"main.corp.example": "10.7.0.80 fd07:7::80", // a route of the main tailnet
		"lan.corp.example":  "10.1.0.9 fd00:1::9",
		"far.corp.example":  "10.200.0.1 fd00:200::1", // through the default gateway
		"dc1.corp.local":    "10.200.0.2 fd00:200::2",
	}
	n.mu.Lock()
	n.extra = addrs
	n.mu.Unlock()
	for _, accept := range []bool{true, false} {
		n.slot1.edit(t, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: accept}, RouteAllSet: true})
		n.wantDNSAt(t, fmt.Sprintf("the slot accepts routes: %v", accept), func() error {
			var errs []error
			for name, want := range addrs {
				got := lookup(t, name, dnsmessage.TypeA) + " " + lookup(t, name, dnsmessage.TypeAAAA)
				errs = append(errs, wantSame(name, got, want))
			}
			return errors.Join(errs...)
		})
	}
}

// TestSlotDNSWithoutResolved checks that extra slots leave other kinds of DNS
// setups alone, and say so.
func TestSlotDNSWithoutResolved(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+lanDNS+"\nsearch lan.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	n := newDNSNet(t)
	n.useWorkDNS()
	n.useMainDNS(t)
	if log := n.slot1.log(t); strings.Contains(log, "dns cleanup") {
		t.Errorf("slot 1 had a problem with its DNS cleanup:\n%s", log)
	}
	magicDNS := tsaddr.Slot(1).ToHost(tsaddr.TailscaleServiceIP())
	for _, accept := range []bool{true, false} {
		n.slot1.stop(syscall.SIGTERM)
		n.slot0.useDNS(t, accept)
		usesTailnet := func() error {
			if strings.Contains(hostDNS(t), "nameserver 100.100.100.100") != accept {
				return errors.New("slot 0 hasn't changed the settings yet")
			}
			return nil
		}
		wantDNS(t, fmt.Sprintf("slot 0 accepts DNS settings: %v", accept), usesTailnet)
		before := n.othersDNS(t)
		t.Logf("without slot 1:\n%s", before)
		check := func(what string) {
			t.Helper()
			wantDNS(t, what, func() error {
				// Who asks tailscaled directly gets an answer, but only for the work
				// tailnet's names.
				errs := []error{wantSame("others", n.othersDNS(t), before)}
				for name, want := range map[string]string{
					"peer.corp.example":    tsaddr.Slot(1).ToHost(n.peer4).String(),
					"workpeer.work.ts.net": tsaddr.Slot(1).ToHost(n.peer4).String(),
					"db.main.example":      "Refused",
				} {
					errs = append(errs, wantSame(name, lookupAt(t, magicDNS, "udp", name, dnsmessage.TypeA), want))
				}
				st, err := n.slot1.StatusWithoutPeers(t.Context())
				if err == nil && !strings.Contains(strings.Join(st.Health, "\n"), "can only be reached by address, because this host's programs don't use systemd-resolved") {
					err = fmt.Errorf("status shows %q", st.Health)
				}
				return errors.Join(append(errs, err)...)
			})
		}
		n.slot1 = startSlot(t, 1)
		n.slot1.useDNS(t, true)
		check("slot 1 started last")
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
			n.slot0.stop(sig)
			n.slot0 = startSlot(t, 0)
			wantDNS(t, "slot 0 started again", usesTailnet)
			check("slot 0 started last")
			n.slot1.stop(sig)
			if err := wantSame("without slot 1", n.othersDNS(t), before); err != nil {
				t.Error(err)
			}
			n.slot1 = startSlot(t, 1)
			check("slot 1 started again")
		}
	}
}

// TestSlotDNSDeadServer checks that when the work tailnet's DNS servers don't
// answer, only lookups of names there fail, and before long.
func TestSlotDNSDeadServer(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	if hostCommands["getent"] == "" {
		t.Skip("needs getent")
	}
	useResolved(t)
	out, err := exec.Command(hostCommands["systemd-resolved"], "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if _, err := fmt.Sscanf(string(out), "systemd %d", &version); err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	// An older one asks up to three times. A program may give up after 10 seconds.
	want := 4 * time.Second
	if version < 257 {
		want = 12 * time.Second
	}
	n := newDNSNet(t)
	setLinkDNS(t, "wan2", lanDNS, "lan.example")
	n.useMainDNS(t)
	n.useWorkDNS()
	n.slot1.useDNS(t, true)
	wantDNS(t, "before", func() error { return n.workDNSWorks(t) })

	n.setDead("work", true)
	timed := func(f func() string) (string, time.Duration) {
		start := time.Now()
		return f(), time.Since(start)
	}
	others := func(what string) {
		for name, want := range map[string]string{
			"db.main.example": "10.8.0.80", "db.elsewhere.example": "10.8.0.80",
			"mainpeer.main.ts.net": n.peer4.String(), "workpeer.work.ts.net": tsaddr.Slot(1).ToHost(n.peer4).String(),
		} {
			if got, took := timed(func() string { return lookup(t, name, dnsmessage.TypeA) }); got != want || took > time.Second {
				t.Errorf("%s: %s is %s after %v; want %s", what, name, got, took, want)
			}
		}
	}
	lookUps := map[string]func(name string) string{
		"systemd-resolved's own interface": lookupShort,
		"glibc": func(name string) string {
			out, err := exec.Command(hostCommands["getent"], "ahosts", name).Output()
			if err != nil {
				return "not found"
			}
			return string(out)
		},
	}
	// systemd-resolved doesn't know yet what the slot's DNS server can do. If it
	// learned from another answer meanwhile that this is less than it assumed, it
	// would start the waiting lookups again.
	for _, method := range []string{"FlushCaches", "ResetServerFeatures"} {
		if err := resolve1(method); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for client, f := range lookUps {
		wg.Go(func() {
			name := strings.ToLower(strings.Fields(client)[0][:4]) + ".corp.example"
			got, took := timed(func() string { return f(name) })
			t.Logf("systemd %d: %s: %q after %v", version, client, got, took)
			if got != "not found" || took > want+time.Second {
				t.Errorf("want a failure after %v", want)
			}
			got, took = timed(func() string { return f(name) })
			t.Logf("systemd %d: %s, again: %q after %v", version, client, got, took)
			if got != "not found" || took > want/2 {
				t.Errorf("want a failure sooner")
			}
		})
	}
	time.Sleep(time.Second)
	others("while a lookup waits")
	wg.Wait()
	others("later")

	n.setDead("work", false)
	wantDNS(t, "after", func() error { return n.workDNSWorks(t) })
}
