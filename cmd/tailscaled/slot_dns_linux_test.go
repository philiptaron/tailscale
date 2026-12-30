// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"tailscale.com/health"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
)

// fakeRoutes are the subnet routes that a slot has accepted.
type fakeRoutes []netip.Prefix

func (f fakeRoutes) hasRoute(ip netip.Addr) bool {
	return slices.ContainsFunc(f, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (f fakeRoutes) isSelf(ip netip.Addr) bool {
	return ip == netip.MustParseAddr("100.64.0.1") || ip == netip.MustParseAddr("fd7a:115c:a1e0::1")
}

// newTestSlotDNS returns the DNS rules of slot 1, for a host with the given name
// in its tailnet.
func newTestSlotDNS(t *testing.T, name string) *slotDNS {
	d := &slotDNS{
		slot:   1,
		logf:   t.Logf,
		health: health.NewTracker(eventbustest.NewBus(t)),
		routes: fakeRoutes(prefixes("10.0.0.0/8", "fd00:5::/32", "8.8.8.0/24", "203.0.113.0/24")),
	}
	d.setSelf((&tailcfg.Node{Name: name}).View())
	return d
}

func fqdns(names ...string) (ret []dnsname.FQDN) {
	for _, n := range names {
		ret = append(ret, dnsname.FQDN(n+"."))
	}
	return ret
}

func resolvers(addrs ...string) (ret []*dnstype.Resolver) {
	for _, a := range addrs {
		ret = append(ret, &dnstype.Resolver{Addr: a})
	}
	return ret
}

// domainsOf returns the domains in cfg that aren't for looking up addresses.
func domainsOf(cfg dns.Config) []string {
	var ret []string
	for name := range cfg.Routes {
		if !isReverseZone(name) {
			ret = append(ret, name.WithoutTrailingDot())
		}
	}
	slices.Sort(ret)
	return ret
}

func TestSlotDNSDomains(t *testing.T) {
	good := resolvers("10.1.1.1")
	for _, tt := range []struct {
		domain  string
		servers []*dnstype.Resolver
		ok      bool
	}{
		{"corp.example", good, true},
		{"Corp.Example", good, true},
		{"eu.corp.example", good, true},
		{"_msdcs.corp.example", good, true},
		{"azurewebsites.net", good, true}, // where a company has its customers' sites
		{"xn--bcher-kva.example", good, true},
		{"corp.internal", good, true},
		{"corp.local", good, true},

		{".", good, false},
		{"com", good, false},
		{"COM", good, false},
		{"xn--p1ai", good, false},
		{"internal", good, false},
		{"ts.net", good, false},
		{"TS.net", good, false},
		{"main.ts.net", good, false},
		{"foo.work.ts.net", good, false},
		{"c.ts.net", good, false},
		{"arpa", good, false},
		{"10.in-addr.arpa", good, false},
		{"64.100.in-addr.arpa", good, false},
		{"0.0.d.f.ip6.arpa", good, false},
		{"home.arpa", good, false},
		{"ipv4only.arpa", good, false},
		{"local", good, false},
		{"localhost", good, false},
		{"foo.localhost", good, false},
		{`\099om`, good, false}, // com
		{`x.\109ain.example`, good, false},
		{"b\u00fccher.example", good, false},
		{"a/b.example", good, false},

		{"corp.example", nil, false},
		{"corp.example", resolvers("10.1.1.1:5353"), true},
		{"corp.example", resolvers("fd00:5::1"), true},
		{"corp.example", resolvers("203.0.113.1"), true},
		{"corp.example", resolvers("100.64.0.2"), true}, // another device in the tailnet
		{"corp.example", resolvers("fd7a:115c:a1e0::2"), true},
		{"corp.example", resolvers("192.168.1.1"), false}, // no route
		{"corp.example", resolvers("fd00:6::1"), false},
		{"corp.example", resolvers("198.51.100.1"), false},
		{"corp.example", resolvers("127.0.0.1"), false},
		{"corp.example", resolvers("127.0.0.53"), false},
		{"corp.example", resolvers("169.254.169.254"), false},
		{"corp.example", resolvers("fe80::1%eth0"), false},
		{"corp.example", resolvers("::ffff:10.1.1.1"), false},
		{"corp.example", resolvers("100.64.0.1"), false}, // this host
		{"corp.example", resolvers("fd7a:115c:a1e0::1"), false},
		{"corp.example", resolvers("100.100.100.100"), false},
		{"corp.example", resolvers("fd7a:115c:a1e0::53"), false},
		{"corp.example", resolvers("240.0.0.2"), false},
		{"corp.example", resolvers("8.8.8.8"), false}, // tailscaled would use HTTPS, through the internet
		{"corp.example", resolvers("https://dns.google/dns-query"), false},
		{"corp.example", resolvers("https://10.1.1.1/dns-query"), false},
		{"corp.example", resolvers("http://100.64.0.2:1234/dns-query"), false},
		{"corp.example", resolvers("dns.corp.example"), false},
		{"corp.example", resolvers(""), false},
	} {
		server := "none"
		if len(tt.servers) > 0 {
			server = strings.ReplaceAll(tt.servers[0].Addr, "/", "")
		}
		t.Run(fmt.Sprintf("%q-with-%q", tt.domain, server), func(t *testing.T) {
			d := newTestSlotDNS(t, "host.work.ts.net.")
			got := d.filterConfig(dns.Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"work.ts.net.": nil,
				dnsname.FQDN(strings.TrimSuffix(tt.domain, ".") + "."): tt.servers,
			}})
			var want []string
			if tt.ok {
				want = append(want, strings.ToLower(tt.domain))
			}
			want = append(want, "work.ts.net")
			slices.Sort(want)
			if names := domainsOf(got); !slices.Equal(names, want) {
				t.Errorf("domains %q; want %q", names, want)
			}
			if refused := d.refused[strings.TrimSuffix(strings.ToLower(tt.domain), ".")]; (refused == "") != tt.ok && tt.domain != "." {
				t.Errorf("reason for refusing: %q", refused)
			}
			if warned := d.health.IsUnhealthy(unusedDNS); warned == tt.ok {
				t.Errorf("warning is %v", warned)
			}
		})
	}
}

// unlockedWriter is an [http.ResponseWriter] that fails the test if mu is locked
// during a write, which can take as long as the client wants.
type unlockedWriter struct {
	t *testing.T
	http.ResponseWriter
	mu *sync.Mutex
}

func (w unlockedWriter) Write(p []byte) (int, error) {
	if !w.mu.TryLock() {
		w.t.Error("the answer is written with the lock held")
	} else {
		w.mu.Unlock()
	}
	return w.ResponseWriter.Write(p)
}

// TestSlotDNSUse checks what "tailscale dns status" gets to know.
func TestSlotDNSUse(t *testing.T) {
	d := newTestSlotDNS(t, "host.work.ts.net.")
	get := func(permitRead bool) (status int, body string) {
		w := httptest.NewRecorder()
		d.serveUse(&localapi.Handler{PermitRead: permitRead}, unlockedWriter{t, w, &d.mu}, httptest.NewRequest("GET", "/localapi/v0/slot-dns", nil))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	want := func(want string) {
		t.Helper()
		if status, got := get(true); status != http.StatusOK || got != want {
			t.Errorf("got status %d, %s\nwant %s", status, got, want)
		}
	}
	want(`{"Domains":[],"NotUsed":null}`)
	d.filterConfig(dns.Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{
		"work.ts.net.":  nil,
		"corp.example.": resolvers("10.1.1.1", "192.168.1.1"),
		"com.":          resolvers("10.1.1.1"),
	}})
	want(`{"Domains":["corp.example","work.ts.net"],"NotUsed":[` +
		`"DNS server 192.168.1.1 for corp.example (the tailnet has no route to it that is used)","com (it is a top-level domain)"]}`)
	d.filterConfig(dns.Config{})
	want(`{"Domains":[],"NotUsed":null}`)
	if status, _ := get(false); status != http.StatusForbidden {
		t.Errorf("without rights, the status is %d", status)
	}
}

// TestSlotDNSOwnDomain checks the domain that the tailnet has by its hosts' names,
// which its control server chooses too.
func TestSlotDNSOwnDomain(t *testing.T) {
	for name, want := range map[string][]string{
		"host.work.ts.net.":      {"work.ts.net"},
		"HOST.Work.TS.net.":      {"work.ts.net"},
		"host.vpn.example.com.":  {"vpn.example.com"},
		"host.com.":              nil,
		"host.ts.net.":           nil,
		"host.corp.local.":       {"corp.local"},
		"host.local.":            nil,
		"host.foo.localhost.":    nil,
		"1.10.in-addr.arpa.":     nil,
		"host.\\109ain.example.": nil,
		"host.":                  nil,
		"host..":                 nil,
		".":                      nil,
		"":                       nil,
	} {
		d := newTestSlotDNS(t, name)
		routes := map[dnsname.FQDN][]*dnstype.Resolver{}
		if _, domain, ok := strings.Cut(name, "."); ok && domain != "" && domain != "." {
			routes[dnsname.FQDN(domain)] = nil // as LocalBackend does
		}
		got := d.filterConfig(dns.Config{Routes: routes, SearchDomains: fqdns("work.ts.net", "example.com")})
		if names := domainsOf(got); !slices.Equal(names, want) {
			t.Errorf("%q: domains %q; want %q", name, names, want)
		}
		var search []string
		for _, s := range got.SearchDomains {
			search = append(search, s.WithoutTrailingDot())
		}
		if !slices.Equal(search, want) {
			t.Errorf("%q: search domains %q; want %q", name, search, want)
		}
		if len(want) == 0 && len(got.Routes) > 0 {
			t.Errorf("%q: got zones for reverse lookups only", name)
		}
	}
}

// fakeOSConfigurator is a host that can send lookups for a domain to a DNS server.
type fakeOSConfigurator struct{ dns.OSConfig }

func (c *fakeOSConfigurator) SetDNS(cfg dns.OSConfig) error { c.OSConfig = cfg; return nil }
func (c *fakeOSConfigurator) SupportsSplitDNS() bool        { return true }
func (c *fakeOSConfigurator) Close() error                  { return nil }
func (c *fakeOSConfigurator) GetBaseConfig() (dns.OSConfig, error) {
	return dns.OSConfig{}, dns.ErrGetBaseConfigNotSupported
}

// TestSlotDNSConfig checks what an extra slot asks of the host's DNS resolver.
func TestSlotDNSConfig(t *testing.T) {
	d := newTestSlotDNS(t, "host.work.ts.net.")
	defer dns.HookSlotConfig.SetForTest(d.filterConfig)()
	bus := eventbustest.NewBus(t)
	host := new(fakeOSConfigurator)
	m := dns.NewManager(t.Logf, host, d.health, tsdial.NewDialer(netmon.NewStatic()), nil, nil, runtime.GOOS, bus)
	defer m.Down()

	quad100 := netip.MustParseAddr("100.100.100.100")
	set := func(cfg dns.Config) {
		t.Helper()
		if err := m.Set(cfg); err != nil {
			t.Fatal(err)
		}
		if len(host.Nameservers) > 0 && (host.Nameservers[0] != quad100 || len(host.MatchDomains) == 0) {
			t.Errorf("the slot takes lookups for other names, or sends them elsewhere: %+v", host.OSConfig)
		}
		if slices.Contains(host.MatchDomains, ".") {
			t.Errorf("the slot is the default resolver: %+v", host.OSConfig)
		}
	}
	domains := func() string {
		var ret []string
		for _, name := range host.MatchDomains {
			if !isReverseZone(name) {
				ret = append(ret, name.WithoutTrailingDot())
			}
		}
		return strings.Join(ret, " ")
	}

	everything := dns.Config{
		AcceptDNS:        true,
		DefaultResolvers: resolvers("10.1.1.1"),
		SearchDomains:    fqdns("work.ts.net", "corp.example", "com"),
		Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"work.ts.net.":         nil,
			"64.100.in-addr.arpa.": nil,
			"corp.example.":        resolvers("10.1.1.1", "192.168.1.1", "10.1.1.2"),
			"com.":                 resolvers("10.1.1.1"),
			"www.bank.example.":    nil,
		},
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"db.work.ts.net.":   {quad100.Next()},
			"db.corp.example.":  {netip.MustParseAddr("10.1.1.5")},
			"www.bank.example.": {netip.MustParseAddr("10.1.1.5")},
		},
		MagicDNSHostsUnrouted: true,
	}
	set(everything)
	if got, want := domains(), "corp.example work.ts.net"; got != want {
		t.Errorf("domains are %q; want %q", got, want)
	}
	if got, want := host.SearchDomains, fqdns("work.ts.net"); !slices.Equal(got, want) {
		t.Errorf("search domains are %q; want %q", got, want)
	}
	if got := len(host.MatchDomains); got != 2+65 {
		t.Errorf("the host's resolver gets %d domains", got)
	}
	for _, zone := range fqdns("0.240.in-addr.arpa", "63.240.in-addr.arpa", "1.0.2.a.c.5.1.1.a.7.d.f.ip6.arpa") {
		if !slices.Contains(host.MatchDomains, zone) {
			t.Errorf("no %s in %q", zone, host.MatchDomains)
		}
	}
	filtered := d.filterConfig(everything)
	if got, want := slices.Sorted(maps.Keys(filtered.Hosts)), fqdns("db.corp.example", "db.work.ts.net"); !slices.Equal(got, want) {
		t.Errorf("records are for %q; want %q", got, want)
	}
	if got, want := filtered.Routes["corp.example."][0].Addr+" "+filtered.Routes["corp.example."][1].Addr, "10.1.1.1 10.1.1.2"; got != want {
		t.Errorf("servers are %q; want %q", got, want)
	}
	status := strings.Join(d.health.Strings(), "\n")
	for _, want := range []string{
		"DNS servers for all other names (only", "search domain corp.example (", "search domain com (",
		"com (it is a top-level domain", "DNS server 192.168.1.1 for corp.example (the tailnet has no route", "www.bank.example (a single name",
	} {
		if !strings.Contains(status, want) {
			t.Errorf("status doesn't have %q:\n%s", want, status)
		}
	}

	// What it uses can change without new settings.
	d.routes = fakeRoutes(nil)
	if err := m.RecompileDNSConfig(); err != nil {
		t.Fatal(err)
	}
	if got, want := domains(), "work.ts.net"; got != want {
		t.Errorf("without routes, domains are %q; want %q", got, want)
	}
	d.routes = fakeRoutes(prefixes("10.0.0.0/8"))

	// Only servers, and the same for all, are not for the host to use directly.
	d.setSelf(tailcfg.NodeView{})
	set(dns.Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{"corp.example.": resolvers("10.1.1.1")}})
	if got, want := domains(), "corp.example"; got != want {
		t.Errorf("domains are %q; want %q", got, want)
	}

	many := map[dnsname.FQDN][]*dnstype.Resolver{"work.ts.net.": nil}
	for i := range 2000 {
		many[dnsname.FQDN(fmt.Sprintf("%d.example.", i))] = resolvers("10.1.1.1")
	}
	d.setSelf((&tailcfg.Node{Name: "host.work.ts.net."}).View())
	set(dns.Config{Routes: many})
	if n := len(host.MatchDomains); n > 256 || !strings.Contains(domains(), "work.ts.net") {
		t.Errorf("%d domains: %s", n, domains())
	}

	set(dns.Config{})
	if len(host.Nameservers) > 0 || len(host.SearchDomains) > 0 || d.health.IsUnhealthy(unusedDNS) {
		t.Errorf("without a tailnet, the slot has %+v, and warnings: %q", host.OSConfig, d.health.Strings())
	}
}
