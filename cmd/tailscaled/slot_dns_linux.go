// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"tailscale.com/health"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/dns"
	"tailscale.com/net/dns/publicdns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

// slotDNS decides what an extra slot uses of its tailnet's DNS settings. The
// tailnet's control server can send any, for any domain.
type slotDNS struct {
	slot tsaddr.Slot

	// Set at startup, before they are needed.
	logf   logger.Logf
	health *health.Tracker
	routes interface {
		// hasRoute reports whether the slot has accepted a subnet route for ip.
		hasRoute(netip.Addr) bool
		// isSelf reports whether ip is this host's address in the tailnet.
		isSelf(netip.Addr) bool
	}

	mu       sync.Mutex
	manager  *dns.Manager      // set when the backend starts
	links    []dns.LinkDomain  // what other interfaces have
	own      dnsname.FQDN      // the tailnet's domain, or empty if there is none
	accepted []dnsname.FQDN    // sorted
	refused  map[string]string // and why
}

// useSlotDNS makes the slot's DNS manager and backend use d.
func useSlotDNS(d *slotDNS) {
	dns.HookSlotConfig.Set(d.filterConfig)
	dns.HookSlotQuery.Set(d.answerQuery)
	dns.HookSlotOSConfigurator.Set(func(logf logger.Logf, ht *health.Tracker, ifName string) (dns.OSConfigurator, error) {
		d.logf = logf
		if _, err := net.InterfaceByName(ifName); err != nil {
			// tailscaled is about to clean up after an earlier one. The settings
			// went away with the interface.
			return dns.NewNoopManager()
		}
		return dns.NewSlotConfigurator(dns.SlotConfiguratorOpts{
			Logf:          logf,
			Health:        ht,
			Slot:          d.slot,
			Interface:     ifName,
			OnLinkDomains: d.setLinks,
		})
	})
	localapi.Register("slot-dns", d.serveUse)
	ipnext.RegisterExtension("slot", func(_ logger.Logf, b ipnext.SafeBackend) (ipnext.Extension, error) {
		if m, ok := b.Sys().DNSManager.GetOK(); ok {
			d.setManager(m)
		}
		return slotExtension{d}, nil
	})
}

func (d *slotDNS) setManager(m *dns.Manager) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.manager = m
}

// setLinks tells d which domains the host's other interfaces have.
func (d *slotDNS) setLinks(links []dns.LinkDomain) {
	d.mu.Lock()
	d.links = links
	m := d.manager
	d.mu.Unlock()
	if m == nil {
		return
	}
	if err := m.RecompileDNSConfig(); err != nil && !errors.Is(err, dns.ErrNoDNSConfig) {
		d.logf("changing DNS domains: %v", err)
	}
}

// slotExtension is the part of a slot's backend that follows the tailnet's domain.
type slotExtension struct{ dns *slotDNS }

func (slotExtension) Name() string    { return "slot" }
func (slotExtension) Shutdown() error { return nil }
func (e slotExtension) Init(h ipnext.Host) error {
	h.Hooks().OnSelfChange.Add(e.dns.setSelf)
	return nil
}

// setSelf tells d what the tailnet knows about this host. That is where its own
// domain is from.
func (d *slotDNS) setSelf(n tailcfg.NodeView) {
	var own dnsname.FQDN
	if n.Valid() {
		own, _ = dnsname.ToFQDN(netmap.MagicDNSSuffixOfNodeName(n.Name()))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.own = lowerCase(own)
}

func lowerCase(name dnsname.FQDN) dnsname.FQDN {
	return dnsname.FQDN(strings.ToLower(string(name)))
}

// maxSlotDomains is how many domains a slot uses at most. Together with those for
// reverse lookups, that is less than the 256 for which systemd-resolved had room
// before version 258.
const maxSlotDomains = 180

// filterConfig returns the part of cfg that an extra slot uses. It never is the
// default resolver, nor does it add search domains besides the tailnet's own.
func (d *slotDNS) filterConfig(cfg dns.Config) dns.Config {
	d.mu.Lock()
	defer d.mu.Unlock()

	ret := dns.Config{
		AcceptDNS: cfg.AcceptDNS,
		OnlyIPv6:  cfg.OnlyIPv6,
		Routes:    map[dnsname.FQDN][]*dnstype.Resolver{},
		Hosts:     map[dnsname.FQDN][]netip.Addr{},
	}
	refused := map[string]string{}
	if len(cfg.DefaultResolvers) > 0 {
		refused["DNS servers for all other names"] = "only the main tailnet can have those"
	}
	for _, name := range cfg.SearchDomains {
		if name := lowerCase(name); name != d.own {
			refused["search domain "+name.WithoutTrailingDot()] = "short names are only for the tailnet's own domain"
		}
	}

	routes := map[dnsname.FQDN][]*dnstype.Resolver{}
	for name, servers := range cfg.Routes {
		name = lowerCase(name)
		routes[name] = append(routes[name], servers...)
	}
	names := slices.Sorted(maps.Keys(routes))
	if i := slices.Index(names, d.own); i > 0 {
		names = slices.Insert(slices.Delete(names, i, i+1), 0, d.own) // in case there are too many
	}
	for _, name := range names {
		all := routes[name]
		if len(all) == 0 && isReverseZone(name) {
			continue // Tailscale's own. The slot's addresses are different ones.
		}
		why := d.whyRefuseDomain(name)
		var servers []*dnstype.Resolver
		if why == "" {
			for _, s := range all {
				if serverWhy := d.whyRefuseServer(s); serverWhy == "" {
					servers = append(servers, s)
				} else {
					refused[fmt.Sprintf("DNS server %s for %s", s.Addr, name.WithoutTrailingDot())] = serverWhy
				}
			}
			switch {
			case name == d.own:
				// tailscaled has the names itself.
			case len(cfg.Hosts[name]) > 0 && len(all) == 0:
				why = "a single name has to be in one of the tailnet's domains"
			case len(servers) == 0:
				why = "none of its DNS servers can be used"
			}
		}
		if why == "" && len(ret.Routes) == maxSlotDomains {
			why = "there are too many"
		}
		if why != "" {
			refused[cmp.Or(name.WithoutTrailingDot(), ".")] = why
			continue
		}
		ret.Routes[name] = servers
		if name == d.own {
			ret.SearchDomains = []dnsname.FQDN{name}
		}
	}
	accepted := slices.Sorted(maps.Keys(ret.Routes))
	for name, ips := range cfg.Hosts {
		name = lowerCase(name)
		if slices.ContainsFunc(accepted, func(d dnsname.FQDN) bool { return d.Contains(name) }) {
			ret.Hosts[name] = append(ret.Hosts[name], ips...)
		}
	}
	if len(accepted) > 0 {
		for _, zone := range reverseZones(d.slot) {
			ret.Routes[zone] = nil
		}
	}

	logList(d.logf, "accepted DNS domains", newIn(accepted, d.accepted))
	logList(d.logf, "no longer has DNS domains", newIn(d.accepted, accepted))
	logList(d.logf, "refused DNS settings", newReasons(refused, d.refused, strings.Compare))
	d.accepted, d.refused = accepted, refused
	reportUnused(d.health, unusedDNS, refused, strings.Compare)
	return ret
}

// serveUse tells "tailscale dns status" which of the tailnet's settings are used.
func (d *slotDNS) serveUse(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	if !h.PermitRead {
		http.Error(w, "slot-dns access denied", http.StatusForbidden)
		return
	}
	domains := []string{}
	d.mu.Lock()
	for _, name := range d.accepted {
		domains = append(domains, name.WithoutTrailingDot())
	}
	notUsed := newReasons(d.refused, nil, strings.Compare)
	d.mu.Unlock() // because a client can take its time to read
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string][]string{"Domains": domains, "NotUsed": notUsed})
}

// unusedDNS makes "tailscale status" list the DNS settings that an extra slot
// doesn't use.
var unusedDNS = health.Register(&health.Warnable{
	Code:     "slot-unused-dns",
	Title:    "Some DNS settings aren't used",
	Severity: health.SeverityLow,
	Text: func(args health.Args) string {
		return "This tailnet's DNS settings that aren't used: " + args[unusedArg]
	},
})

// plainDomain matches what is safe to compare with other domains. Elsewhere, a
// backslash can start a number that stands for another character.
var plainDomain = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.$`)

const tsNet dnsname.FQDN = "ts.net."

// whyRefuseDomain returns why an extra slot doesn't send lookups in a domain to
// its tailnet, or an empty string if it may. d.mu must be held.
func (d *slotDNS) whyRefuseDomain(name dnsname.FQDN) string {
	if name == "." {
		return "only the main tailnet can have all names"
	}
	if !plainDomain.MatchString(string(name)) {
		return "it isn't a normal domain name"
	}
	switch {
	case isReverseZone(name):
		return "it is for looking up addresses, or for the host's own network"
	case name == "local.", dnsname.FQDN("localhost.").Contains(name):
		// Many organizations have a domain under local, though it is for finding
		// devices on a LAN.
		return "it is for the host's own network"
	case name.NumLabels() < 2:
		// This doesn't catch a suffix such as co.uk, under which many
		// organizations have a domain. That would take a list of them.
		return "it is a top-level domain"
	case name == tsNet || tsNet.Contains(name) && name != d.own:
		return "it isn't the tailnet's own domain"
	}
	for _, link := range d.links {
		if link.Domain == "." || !link.Domain.Contains(name) || link.Domain == tsNet && name == d.own {
			continue
		}
		// systemd-resolved would ask both and take the first answer, or only the
		// slot if its domain is the longer one.
		has := " has " + link.Domain.WithoutTrailingDot()
		s, ok := tsaddr.SlotOfInterface(link.Interface)
		switch {
		case !ok:
			return "this host" + has
		case s == 0:
			return "the main tailnet" + has
		case s < d.slot:
			return fmt.Sprintf("slot %d%s", s, has)
		}
	}
	return ""
}

func isReverseZone(name dnsname.FQDN) bool {
	return dnsname.FQDN("arpa.").Contains(name)
}

// whyRefuseServer returns why an extra slot doesn't use a DNS server, or an empty
// string if it does. Lookups must only leave the host through the tailnet.
func (d *slotDNS) whyRefuseServer(r *dnstype.Resolver) string {
	ipp, ok := r.IPPort()
	ip := ipp.Addr()
	// tailscaled uses HTTPS for those that it knows, and connects to them
	// without the tailnet.
	if _, _, known := publicdns.DoHEndpointFromIP(ip); known || !ok {
		return "it isn't an ordinary DNS server in the tailnet"
	}
	switch {
	case ip == tsaddr.TailscaleServiceIP(), ip == tsaddr.TailscaleServiceIPv6(), d.routes.isSelf(ip):
		return "it is this host"
	case tsaddr.IsTailscaleIP(ip), d.routes.hasRoute(ip):
		return ""
	}
	return "the tailnet has no route to it that is used"
}

// reverseZones returns the domains for looking up the names that belong to the
// addresses under which the host sees the devices in a slot's tailnet.
func reverseZones(s tsaddr.Slot) []dnsname.FQDN {
	var zones []dnsname.FQDN
	first := s.IPv4Range().Addr().As4()
	for i := range byte(64) { // The range is a /10, and a zone is a /16.
		ip := netip.AddrFrom4([4]byte{first[0], first[1] + i})
		zones = append(zones, dnsname.FQDN(strings.TrimPrefix(reverseName(ip), "0.0.")))
	}
	ip := s.IPv6Range().Addr() // a /48
	return append(zones, dnsname.FQDN(strings.TrimPrefix(reverseName(ip), strings.Repeat("0.", 20))))
}
