// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
)

// runDNSServer answers DNS queries at addr on this thread's host, with UDP and
// TCP. A nil answer isn't sent.
func runDNSServer(t *testing.T, addr string, answer func(network string, q []byte) []byte) {
	t.Helper()
	addr = net.JoinHostPort(addr, "53")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		for {
			buf := make([]byte, 4096)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			go func() {
				if a := answer("udp", buf[:n]); a != nil {
					pc.WriteTo(a, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					q, err := readTCPMessage(c)
					if err != nil {
						return
					}
					if a := answer("tcp", q); a != nil {
						c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
					}
				}
			}()
		}
	}()
}

func readTCPMessage(r io.Reader) ([]byte, error) {
	var size uint16
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	msg := make([]byte, size)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

// dnsQuery returns a query. If edns is true, it is one of a client that knows
// about EDNS.
func dnsQuery(t *testing.T, name string, typ dnsmessage.Type, edns bool) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET}},
	}
	if edns {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(".")}
		if err := h.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatal(err)
		}
		m.Additionals = []dnsmessage.Resource{{Header: h, Body: new(dnsmessage.OPTResource)}}
	}
	return packDNS(t, m)
}

func packDNS(t *testing.T, m dnsmessage.Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unpackDNS(t *testing.T, b []byte) (m dnsmessage.Message) {
	t.Helper()
	if err := m.Unpack(b); err != nil {
		t.Fatalf("unpacking %q: %v", b, err)
	}
	return m
}

// addrRecord returns an A or AAAA record.
func addrRecord(name, ip string) dnsmessage.Resource {
	addr := netip.MustParseAddr(ip)
	h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 60}
	if addr.Is4() {
		h.Type = dnsmessage.TypeA
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: addr.As4()}}
	}
	h.Type = dnsmessage.TypeAAAA
	return dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: addr.As16()}}
}

// addrsIn returns the addresses in a DNS message, in order.
func addrsIn(m dnsmessage.Message) string {
	var ret []string
	add := func(b []byte, size int) {
		for b := range slices.Chunk(b, size) {
			ip, _ := netip.AddrFromSlice(b)
			ret = append(ret, ip.String())
		}
	}
	for _, r := range slices.Concat(m.Answers, m.Authorities, m.Additionals) {
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			add(b.A[:], 4)
		case *dnsmessage.AAAAResource:
			add(b.AAAA[:], 16)
		case *dnsmessage.HTTPSResource:
			for _, p := range b.Params {
				if len(p.Value) == 0 {
					ret = append(ret, "none")
				}
				switch p.Key {
				case dnsmessage.SVCParamIPv4Hint:
					add(p.Value, 4)
				case dnsmessage.SVCParamIPv6Hint:
					add(p.Value, 16)
				}
			}
		}
	}
	return strings.Join(ret, " ")
}

// withoutAddrs describes all else in a DNS message.
func withoutAddrs(m dnsmessage.Message) string {
	m.AuthenticData = false
	var ret strings.Builder
	fmt.Fprintf(&ret, "%+v %v\n", m.Header, m.Questions)
	for _, records := range [][]dnsmessage.Resource{m.Answers, m.Authorities, m.Additionals} {
		ret.WriteString("records:\n")
		for _, r := range records {
			switch b := r.Body.(type) {
			case *dnsmessage.AResource, *dnsmessage.AAAAResource:
				continue
			case *dnsmessage.HTTPSResource:
				b.DeleteParam(dnsmessage.SVCParamIPv4Hint)
				b.DeleteParam(dnsmessage.SVCParamIPv6Hint)
			}
			h := r.Header
			fmt.Fprintf(&ret, "%v %v %v %v %+v\n", h.Name, h.Type, h.Class, h.TTL, r.Body)
		}
	}
	return ret.String()
}

// newTestSlotDNSManager returns the DNS manager of slot 1 on a private host. The
// tailnet has the domain corp.example, for which work answers. For all other names
// the host's own resolver does.
func newTestSlotDNSManager(t *testing.T, work, host func(network string, q []byte) []byte) *dns.Manager {
	t.Helper()
	ip(t, "addr add 10.1.1.1/32 dev lo")
	runDNSServer(t, "10.1.1.1", work)
	runDNSServer(t, stubResolver.String(), host)
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d := newTestSlotDNS(t, "host.work.ts.net.")
	t.Cleanup(dns.HookSlotConfig.SetForTest(d.filterConfig))
	t.Cleanup(dns.HookSlotQuery.SetForTest(d.answerQuery))
	bus := eventbustest.NewBus(t)
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(bus)
	m := dns.NewManager(t.Logf, new(fakeOSConfigurator), d.health, dialer, nil, nil, runtime.GOOS, bus)
	t.Cleanup(func() { m.Down() })
	if err := m.Set(dns.Config{
		AcceptDNS: true,
		Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"work.ts.net.":  nil,
			"corp.example.": resolvers("10.1.1.1"),
		},
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"peer.work.ts.net.": {netip.MustParseAddr("100.64.0.5"), netip.MustParseAddr("fd7a:115c:a1e0::5")},
			"db.work.ts.net.":   {netip.MustParseAddr("10.1.1.6")},
			"self.work.ts.net.": {netip.MustParseAddr("127.0.0.1")},
		},
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestSlotDNSAnswers checks that an extra slot translates addresses in answers
// from its tailnet, and changes nothing else.
func TestSlotDNSAnswers(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	name := func(s string) dnsmessage.Name { return dnsmessage.MustNewName(s + ".") }
	header := func(n string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name(n), Type: typ, Class: dnsmessage.ClassINET, TTL: 60}
	}
	cname := func(from, to string) dnsmessage.Resource {
		return dnsmessage.Resource{Header: header(from, dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: name(to)}}
	}
	// Addresses that a name in the tailnet can't have are everywhere.
	https := dnsmessage.SVCBResource{Priority: 1, Target: name("svc.corp.example")}
	https.SetParam(dnsmessage.SVCParamALPN, []byte("\x02h2"))
	https.SetParam(dnsmessage.SVCParamIPv4Hint, []byte{100, 64, 0, 5, 240, 64, 0, 5, 10, 1, 1, 5})
	https.SetParam(dnsmessage.SVCParamIPv6Hint, slices.Concat(netip.IPv6Loopback().AsSlice(), netip.MustParseAddr("fd7a:115c:a1e0::5").AsSlice()))
	onlyRefused := dnsmessage.SVCBResource{Priority: 1, Target: name("svc.corp.example")}
	onlyRefused.SetParam(dnsmessage.SVCParamIPv4Hint, []byte{240, 64, 0, 5})
	onlyRefused.SetParam(dnsmessage.SVCParamIPv6Hint, netip.IPv6Loopback().AsSlice())

	// All servers have the same records, so only the domain decides.
	answers := map[string]dnsmessage.Message{}
	for _, domain := range []string{"corp.example", "main.example"} {
		answers["peer."+domain+". TypeA"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			addrRecord("peer."+domain, "100.64.0.5"), addrRecord("peer."+domain, "240.64.0.5"), addrRecord("peer."+domain, "10.1.1.5"),
		}}
		answers["peer."+domain+". TypeAAAA"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			addrRecord("peer."+domain, "::1"), addrRecord("peer."+domain, "fd7a:115c:a1e0::5"), addrRecord("peer."+domain, "fd00:5::5"),
		}}
		answers["self."+domain+". TypeA"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			cname("self."+domain, "www.elsewhere.example"), addrRecord("www.elsewhere.example", "127.0.0.1"),
		}}
		answers["self."+domain+". TypeHTTPS"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			{Header: header("self."+domain, dnsmessage.TypeHTTPS), Body: &dnsmessage.HTTPSResource{SVCBResource: onlyRefused}},
		}}
		answers["db."+domain+". TypeA"] = dnsmessage.Message{Answers: []dnsmessage.Resource{addrRecord("db."+domain, "10.1.1.5"), addrRecord("db."+domain, "192.168.1.1")}}
		answers["www."+domain+". TypeA"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			cname("www."+domain, "www.elsewhere.example"), cname("www.elsewhere.example", "peer.main.ts.net"), addrRecord("peer.main.ts.net", "100.64.0.5"),
		}}
		answers["more."+domain+". TypeNS"] = dnsmessage.Message{
			Header:      dnsmessage.Header{Authoritative: true, AuthenticData: true},
			Answers:     []dnsmessage.Resource{{Header: header("more."+domain, dnsmessage.TypeNS), Body: &dnsmessage.NSResource{NS: name("ns1." + domain)}}},
			Authorities: []dnsmessage.Resource{addrRecord("ns1."+domain, "100.64.0.6"), addrRecord("ns1."+domain, "240.64.0.6")},
			Additionals: []dnsmessage.Resource{addrRecord("ns1."+domain, "240.64.0.7"), addrRecord("ns1."+domain, "100.64.0.7")},
		}
		answers["svc."+domain+". TypeHTTPS"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			{Header: header("svc."+domain, dnsmessage.TypeHTTPS), Body: &dnsmessage.HTTPSResource{SVCBResource: https}},
		}}
		answers["txt."+domain+". TypeTXT"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			{Header: header("txt."+domain, dnsmessage.TypeTXT), Body: &dnsmessage.TXTResource{TXT: []string{"100.64.0.5"}}},
		}}
		answers["odd."+domain+". 4711"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			{Header: header("odd."+domain, 4711), Body: &dnsmessage.UnknownResource{Type: 4711, Data: []byte{100, 64, 0, 5}}},
		}}
		var big []dnsmessage.Resource
		for range 200 {
			big = append(big, addrRecord("big."+domain, "100.64.0.5"))
		}
		answers["big."+domain+". TypeA"] = dnsmessage.Message{Answers: big}
	}
	for q, ptr := range map[string]string{
		reverseName(netip.MustParseAddr("10.1.1.5")):   "db.main.example",
		reverseName(netip.MustParseAddr("240.64.0.5")): "peer.slot2.example",
		reverseName(netip.MustParseAddr("fd00:5::5")):  "db.main.example",
	} {
		answers[q+" TypePTR"] = dnsmessage.Message{Answers: []dnsmessage.Resource{
			{Header: header(strings.TrimSuffix(q, "."), dnsmessage.TypePTR), Body: &dnsmessage.PTRResource{PTR: name(ptr)}},
		}}
	}
	server := func(server string) func(network string, q []byte) []byte {
		return func(network string, qb []byte) []byte {
			var m dnsmessage.Message
			if m.Unpack(qb) != nil || len(m.Questions) != 1 {
				return nil
			}
			a, ok := answers[strings.ToLower(m.Questions[0].Name.String())+" "+m.Questions[0].Type.String()]
			a.ID, a.Response, a.RecursionDesired, a.RecursionAvailable = m.ID, true, m.RecursionDesired, true
			a.Questions = m.Questions
			// Pack writes to these.
			a.Answers, a.Authorities, a.Additionals = slices.Clone(a.Answers), slices.Clone(a.Authorities), slices.Clone(a.Additionals)
			if len(m.Additionals) > 0 { // EDNS
				opt := m.Additionals[0]
				opt.Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 65001, Data: []byte(server)}}}
				a.Additionals = append(a.Additionals, opt)
			}
			if !ok {
				a.RCode = dnsmessage.RCodeNameError
			}
			if network == "udp" && len(a.Answers) > 100 {
				a.Truncated, a.Answers = true, a.Answers[:2]
			}
			b, err := a.Pack()
			if err != nil {
				t.Errorf("%s: %v", server, err)
			}
			return b
		}
	}
	work, host := server("work"), server("host")
	m := newTestSlotDNSManager(t, work, host)

	query := func(t *testing.T, network string, q []byte) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		a, err := m.Query(ctx, bytes.Clone(q), network, netip.MustParseAddrPort("127.0.0.1:1234"))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, edns := range []string{"edns", "plain"} {
			run := func(name string, typ dnsmessage.Type, f func(t *testing.T, q []byte)) {
				t.Run(strings.Join([]string{network, edns, name, typ.String()}, "-"), func(t *testing.T) {
					f(t, dnsQuery(t, name, typ, edns == "edns"))
				})
			}
			unchanged := func(name string, typ dnsmessage.Type, server func(string, []byte) []byte) {
				run(name, typ, func(t *testing.T, q []byte) {
					if got, want := query(t, network, q), server(network, q); !bytes.Equal(got, want) {
						t.Errorf("answer is\n%+v; want\n%+v", unpackDNS(t, got), unpackDNS(t, want))
					}
				})
			}
			changed := func(name string, typ dnsmessage.Type, want string) {
				run(name, typ, func(t *testing.T, q []byte) {
					gotBytes, before := query(t, network, q), unpackDNS(t, work(network, q))
					got := unpackDNS(t, gotBytes)
					if addrs := addrsIn(got); addrs != want {
						t.Errorf("addresses are %q; want %q", addrs, want)
					}
					if got.AuthenticData {
						t.Error("the answer claims to be the original one")
					}
					if got, want := withoutAddrs(got), withoutAddrs(before); got != want {
						t.Errorf("more than the addresses has changed: got\n%s; want\n%s", got, want)
					}
				})
			}

			changed("peer.corp.example", dnsmessage.TypeA, "240.0.0.5 10.1.1.5")
			changed("PEER.Corp.Example", dnsmessage.TypeA, "240.0.0.5 10.1.1.5")
			changed("peer.corp.example", dnsmessage.TypeAAAA, "fd7a:115c:a201::5 fd00:5::5")
			changed("www.corp.example", dnsmessage.TypeA, "240.0.0.5")
			changed("more.corp.example", dnsmessage.TypeNS, "240.0.0.6 240.0.0.7")
			changed("svc.corp.example", dnsmessage.TypeHTTPS, "240.0.0.5 10.1.1.5 fd7a:115c:a201::5")
			changed("self.corp.example", dnsmessage.TypeA, "")
			changed("self.corp.example", dnsmessage.TypeHTTPS, "")
			unchanged("db.corp.example", dnsmessage.TypeA, work)
			unchanged("txt.corp.example", dnsmessage.TypeTXT, work)
			unchanged("odd.corp.example", 4711, work)
			unchanged("none.corp.example", dnsmessage.TypeA, work)

			for _, n := range []string{"peer", "db", "www", "self", "none", "big"} {
				unchanged(n+".main.example", dnsmessage.TypeA, host)
			}
			unchanged("peer.main.example", dnsmessage.TypeAAAA, host)
			unchanged("more.main.example", dnsmessage.TypeNS, host)
			unchanged("svc.main.example", dnsmessage.TypeHTTPS, host)
			for _, ip := range []string{"10.1.1.5", "240.64.0.5", "fd00:5::5"} {
				unchanged(strings.TrimSuffix(reverseName(netip.MustParseAddr(ip)), "."), dnsmessage.TypePTR, host)
			}

			if network == "tcp" {
				changed("big.corp.example", dnsmessage.TypeA, strings.TrimSpace(strings.Repeat("240.0.0.5 ", 200)))
			} else {
				run("big.corp.example", dnsmessage.TypeA, func(t *testing.T, q []byte) {
					got := unpackDNS(t, query(t, network, q))
					if !got.Truncated || len(got.Answers) > 0 || got.ID != 1234 || len(got.Questions) != 1 || (len(got.Additionals) == 1) != (edns == "edns") {
						t.Errorf("answer is %+v; want one that sends the client to TCP", got)
					}
				})
			}

			// What tailscaled itself knows.
			own := func(name string, typ dnsmessage.Type, check func(t *testing.T, got dnsmessage.Message)) {
				run(name, typ, func(t *testing.T, q []byte) {
					got := unpackDNS(t, query(t, network, q))
					check(t, got)
					hasEDNS := len(got.Additionals) > 0 && got.Additionals[0].Header.Type == dnsmessage.TypeOPT
					if hasEDNS != (edns == "edns") || len(got.Additionals) > 1 {
						t.Errorf("additional records are %+v", got.Additionals)
					}
				})
			}
			own("self.work.ts.net", dnsmessage.TypeA, func(t *testing.T, got dnsmessage.Message) {
				if addrsIn(got) != "" || got.RCode != dnsmessage.RCodeSuccess {
					t.Errorf("answer is %+v; want one without records", got)
				}
			})
			for ip, typ := range map[string]dnsmessage.Type{"240.0.0.5": dnsmessage.TypeA, "fd7a:115c:a201::5": dnsmessage.TypeAAAA} {
				own("peer.work.ts.net", typ, func(t *testing.T, got dnsmessage.Message) {
					if addrs := addrsIn(got); addrs != ip {
						t.Errorf("address is %s; want %s", addrs, ip)
					}
				})
				reverse := reverseName(netip.MustParseAddr(ip))
				own(strings.TrimSuffix(reverse, "."), dnsmessage.TypePTR, func(t *testing.T, got dnsmessage.Message) {
					if len(got.Answers) != 1 || got.Answers[0].Header.Name != got.Questions[0].Name || got.Questions[0].Name.String() != reverse || got.ID != 1234 {
						t.Fatalf("answer is %+v", got)
					}
					if name := got.Answers[0].Body.(*dnsmessage.PTRResource).PTR.String(); name != "peer.work.ts.net." {
						t.Errorf("name is %q", name)
					}
				})
			}
			unknown := map[string]dnsmessage.Type{"none.work.ts.net": dnsmessage.TypeA}
			for _, ip := range []string{"240.0.0.9", "fd7a:115c:a201::9"} {
				unknown[strings.TrimSuffix(reverseName(netip.MustParseAddr(ip)), ".")] = dnsmessage.TypePTR
			}
			for name, typ := range unknown {
				own(name, typ, func(t *testing.T, got dnsmessage.Message) {
					if got.RCode != dnsmessage.RCodeNameError {
						t.Errorf("answer is %+v; want that there's no such name", got)
					}
				})
			}
		}
	}

	// If the host has another DNS server, it isn't one for the tailnet to ask.
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 10.1.1.1\nnameserver 127.0.0.53\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got := unpackDNS(t, query(t, "udp", dnsQuery(t, "peer.main.example", dnsmessage.TypeA, false)))
	if got.RCode != dnsmessage.RCodeRefused || len(got.Answers) > 0 {
		t.Errorf("answer is %+v; want a refusal", got)
	}
}

// TestSlotDNSWhyRefuseAddr checks which addresses names in the tailnet can have.
func TestSlotDNSWhyRefuseAddr(t *testing.T) {
	const (
		wrong = "no name has an address like that"
		other = "it is for another tailnet on this host"
	)
	d := &slotDNS{slot: 2}
	for ip, want := range map[string]string{
		"240.64.0.0": "", "240.127.255.255": "", "fd7a:115c:a202::5": "",
		// Outside the tailnet.
		"10.1.2.3": "", "172.17.0.1": "", "192.168.1.1": "", "8.8.8.8": "", "::ffff:10.1.2.3": "",
		"fd00:1::1": "", "2001:4860:4860::8888": "", "64:ff9b::c0a8:101": "",

		"127.0.0.1": wrong, "127.0.0.53": wrong, "0.0.0.0": wrong, "169.254.169.254": wrong, "224.0.0.251": wrong,
		"::1": wrong, "::": wrong, "fe80::1": wrong, "ff02::fb": wrong, "ff0e::1": wrong, "::ffff:127.0.0.1": wrong,

		"100.64.0.5": other, "100.100.100.100": other, "240.0.0.5": other, "240.128.0.5": other, "255.191.255.255": other,
		"fd7a:115c:a1e0::5": other, "fd7a:115c:a201::5": other, "fd7a:115c:a23f::5": other, "::ffff:100.64.0.5": other,
	} {
		if got := d.whyRefuseAddr(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %q; want %q", ip, got, want)
		}
	}
}

// TestSlotDNSNoAnswer checks that a DNS server that doesn't answer only holds up
// lookups that go there, and not for long.
func TestSlotDNSNoAnswer(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	work := func(network string, q []byte) []byte {
		m := unpackDNS(t, q)
		switch name := m.Questions[0].Name.String(); {
		case strings.HasPrefix(name, "dead"):
			return nil
		case strings.HasPrefix(name, "garbage"):
			m.Response = true
			b := packDNS(t, m)
			binary.BigEndian.PutUint16(b[6:], 7) // answers that aren't there
			return b
		}
		return packDNS(t, dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions})
	}
	m := newTestSlotDNSManager(t, work, work)
	query := func(t *testing.T, network, name string, edns bool) (dnsmessage.Message, time.Duration) {
		start := time.Now()
		a, err := m.Query(context.Background(), dnsQuery(t, name, dnsmessage.TypeA, edns), network, netip.MustParseAddrPort("127.0.0.1:1234"))
		if err != nil {
			t.Fatal(err)
		}
		return unpackDNS(t, a), time.Since(start)
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, edns := range []bool{true, false} {
			for name, minTime := range map[string]time.Duration{"dead": 3 * time.Second, "garbage": 0} {
				t.Run(fmt.Sprintf("%s-%s-edns=%v", name, network, edns), func(t *testing.T) {
					t.Parallel()
					a, took := query(t, network, name+".corp.example", edns)
					if took < minTime || took > minTime+1500*time.Millisecond {
						t.Errorf("took %v", took)
					}
					if a.RCode != dnsmessage.RCodeServerFailure || a.ID != 1234 || len(a.Questions) != 1 || !a.Response || len(a.Answers) > 0 {
						t.Errorf("answer is %+v; want a failure", a)
					}
					if !edns {
						if len(a.Additionals) > 0 {
							t.Errorf("the answer has EDNS")
						}
					} else if o := a.Additionals[0].Body.(*dnsmessage.OPTResource).Options; len(o) != 1 || o[0].Code != 15 || !bytes.HasPrefix(o[0].Data, []byte{0, 23}) {
						t.Errorf("EDNS options are %+v; want the reason", o)
					}
				})
			}
		}
	}
	t.Run("others", func(t *testing.T) {
		t.Parallel()
		time.Sleep(time.Second) // while the rest wait
		for _, name := range []string{"live.corp.example", "live.main.example"} {
			if a, took := query(t, "udp", name, true); took > 500*time.Millisecond || a.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("%s: %v after %v", name, a.RCode, took)
			}
		}
	})
}

// TestSlotDNSAnswerGrows checks that an answer that gets longer still fits, or
// that the client asks for it with TCP.
func TestSlotDNSAnswerGrows(t *testing.T) {
	q := dnsQuery(t, "_ldap._tcp.dc._msdcs.corp.example", dnsmessage.TypeSRV, false)
	// Many servers shorten the target of an SRV record, as here, to a pointer to
	// the question's name.
	h := unpackDNS(t, q)
	h.Response = true
	a := packDNS(t, h)
	const n = 20
	binary.BigEndian.PutUint16(a[6:], n+1)
	name := []byte{0xc0, 12}
	a = append(a, name...)
	a = append(a, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 100, 64, 0, 5) // A
	for range n {
		a = append(a, name...)
		a = append(a, 0, 33, 0, 1, 0, 0, 0, 60, 0, 8, 0, 0, 0, 0, 1, 133) // SRV
		a = append(a, name...)
	}
	if len(a) > 512 {
		t.Fatalf("the answer has %d bytes", len(a))
	}
	d := newTestSlotDNS(t, "host.work.ts.net.")
	for _, family := range []string{"udp", "tcp"} {
		b, err := d.toHost(h.Questions[0].Name, q, a, family)
		if err != nil {
			t.Fatal(err)
		}
		m := unpackDNS(t, b)
		if family == "tcp" {
			if m.Truncated || len(m.Answers) != n+1 || addrsIn(m) != "240.0.0.5" {
				t.Errorf("tcp: answer is %+v", m)
			}
		} else if !m.Truncated || len(m.Answers) != 0 || len(b) > 512 {
			t.Errorf("udp: answer has %d bytes: %+v", len(b), m)
		}
	}
}

func TestReverseName(t *testing.T) {
	for ip, want := range map[string]string{
		"100.64.0.5":         "5.0.64.100.in-addr.arpa.",
		"fd7a:115c:a1e0::5a": "a.5." + strings.Repeat("0.", 18) + "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.",
	} {
		ip := netip.MustParseAddr(ip)
		if got := reverseName(ip); got != want {
			t.Errorf("%v: name is %q; want %q", ip, got, want)
		}
		if got, ok := parseReverseName(strings.ToUpper(want)); !ok || got != ip {
			t.Errorf("%q: address is %v, %v; want %v", want, got, ok, ip)
		}
	}
	for _, name := range []string{
		"", ".", "in-addr.arpa.", ".in-addr.arpa.", "0.64.100.in-addr.arpa.", "1.5.0.64.100.in-addr.arpa.", "05.0.64.100.in-addr.arpa.",
		"5.0.64.100.in-addr.arpa", "5.0.64.100.example.", "b._dns-sd._udp.0.0.64.100.in-addr.arpa.",
		"ip6.arpa.", strings.Repeat("0.", 31) + "ip6.arpa.", strings.Repeat("0.", 33) + "ip6.arpa.", strings.Repeat("00.", 16) + "ip6.arpa.", strings.Repeat("g.", 32) + "ip6.arpa.",
	} {
		if ip, ok := parseReverseName(name); ok {
			t.Errorf("%q: address is %v; want none", name, ip)
		}
	}
	for s := tsaddr.Slot(1); s <= tsaddr.MaxSlot; s++ {
		zones := reverseZones(s)
		if len(zones) != 65 {
			t.Errorf("slot %d has %d zones", s, len(zones))
		}
		for _, r := range []netip.Prefix{s.IPv4Range(), s.IPv6Range()} {
			for _, tt := range []struct {
				ip   netip.Addr
				want bool
			}{{r.Addr(), true}, {netipx.PrefixLastIP(r), true}, {r.Addr().Prev(), false}, {netipx.PrefixLastIP(r).Next(), false}} {
				in := slices.ContainsFunc(zones, func(z dnsname.FQDN) bool { return z.Contains(dnsname.FQDN(reverseName(tt.ip))) })
				if tt.ip.IsValid() && in != tt.want {
					t.Errorf("slot %d: reverse lookups of %v are the slot's: %v", s, tt.ip, in)
				}
			}
		}
	}
}
