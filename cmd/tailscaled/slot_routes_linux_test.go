// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"maps"
	"net/netip"
	"slices"
	"testing"
)

func TestWhyRefuseRoute(t *testing.T) {
	for _, s := range []string{
		"10.0.0.0/8", "10.1.2.3/32", "172.16.0.0/12", "192.168.0.0/16", "192.168.1.0/24",
		"8.8.8.0/24", "8.8.8.8/32",
		"fd00:1::/64", "fd7a:115c::/40",
		"2001:db8:1::/48", "2606:4700:4700::1111/128",
	} {
		if why := whyRefuseRoute(netip.MustParsePrefix(s)); why != "" {
			t.Errorf("%s: refused, because %s", s, why)
		}
	}
	for _, s := range []string{
		"0.0.0.0/0", "::/0", // exit nodes
		"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", // the same, in halves
		"8.0.0.0/8", "8.8.0.0/16", "8.8.8.0/23", "2000::/3", "2001:db8::/47",
		"10.0.0.0/7", "172.16.0.0/11", "192.168.0.0/15", "fc00::/6", // more than private
		"100.64.0.0/9", "100.0.0.0/8", // other tailnets
		"240.0.0.0/4", "240.0.0.0/10", "240.64.0.0/10", "240.64.1.2/32", "255.255.255.255/32",
		"fd7a:115c:a1e0::/47", "fd7a:115c:a200::/40", "fd7a:115c:a201::1/128", "fd7a:115c::/32",
		"fc00::/7", "fd00::/8", // These hold all tailnets.
		"0.0.0.0/8", "0.1.2.0/24", "127.0.0.0/8", "127.0.0.1/32", "169.254.0.0/16", "169.254.169.254/32", "224.0.0.0/24",
		"::1/128", "::/128", "fe80::/10", "fe80::1/128", "ff00::/8", "ff02::1/128", "64:ff9b::/96", "::ffff:0:0/96",
		"::ffff:10.0.0.0/104", "::ffff:8.8.8.8/128", "::ffff:240.64.1.2/128", // IPv4 in disguise
	} {
		if whyRefuseRoute(netip.MustParsePrefix(s)) == "" {
			t.Errorf("%s: accepted", s)
		}
	}
	for s, want := range map[string]bool{
		"100.64.0.0/10":               true,
		"100.100.100.100/32":          true,
		"fd7a:115c:a1e0::/48":         true,
		"fd7a:115c:a1e0:b1a:0:7::/96": true,
		"100.64.0.0/9":                false,
		"240.0.0.0/10":                false,
		"fd7a:115c:a201::1/128":       false,
		"10.0.0.0/8":                  false,
	} {
		if got := inTailnetRange(netip.MustParsePrefix(s)); got != want {
			t.Errorf("inTailnetRange(%s) = %v; want %v", s, got, want)
		}
	}
}

func TestSlotTableRoutes(t *testing.T) {
	for _, tt := range []struct {
		name                                string
		accepted, slot0, host               []netip.Prefix
		hostNeeds                           []string
		wantRoutes, wantThrow               []netip.Prefix
		wantHiddenBySlot0, wantHiddenByHost []netip.Prefix
		wantHiddenByNeed                    []netip.Prefix
	}{
		{
			name:       "nothing-in-common",
			accepted:   prefixes("10.0.0.0/8", "fd00:1::/32"),
			host:       prefixes("0.0.0.0/0", "192.168.1.0/24", "::/0", "fe80::/64"),
			wantRoutes: prefixes("10.0.0.0/8", "fd00:1::/32"),
		},
		{
			name:       "host-network-in-route",
			accepted:   prefixes("10.0.0.0/8", "fd00:1::/32"),
			host:       prefixes("10.1.0.0/16", "10.2.3.4/32", "10.1.0.0/16", "fd00:1:2::/64"),
			wantRoutes: prefixes("10.0.0.0/8", "fd00:1::/32"),
			wantThrow:  prefixes("10.1.0.0/16", "10.2.3.4/32", "fd00:1:2::/64"),
		},
		{
			name:             "same-network",
			accepted:         prefixes("192.168.1.0/24", "fd00:1::/64"),
			host:             prefixes("192.168.1.0/24", "fd00:1::/64"),
			wantHiddenByHost: prefixes("192.168.1.0/24", "fd00:1::/64"),
		},
		{
			name:             "route-in-host-network",
			accepted:         prefixes("192.168.1.0/25", "192.168.1.128/25", "fd00:1::1/128"),
			host:             prefixes("192.168.1.0/24", "fd00:1::/64"),
			wantHiddenByHost: prefixes("192.168.1.0/25", "192.168.1.128/25", "fd00:1::1/128"),
		},
		{
			name:             "both",
			accepted:         prefixes("10.0.0.0/8", "10.1.2.0/24"),
			host:             prefixes("10.1.0.0/16"),
			wantRoutes:       prefixes("10.0.0.0/8"),
			wantThrow:        prefixes("10.1.0.0/16"),
			wantHiddenByHost: prefixes("10.1.2.0/24"),
		},
		{
			name:              "slot0-has-same-or-wider",
			accepted:          prefixes("10.7.0.0/16", "172.20.0.0/16", "fd07::/32", "fd08:1::/32"),
			slot0:             prefixes("10.7.0.0/16", "172.16.0.0/12", "fd07::/32", "fd08::/16"),
			host:              prefixes("10.7.0.0/16", "fd07::/32"), // which slot 0 comes before
			wantHiddenBySlot0: prefixes("10.7.0.0/16", "172.20.0.0/16", "fd07::/32", "fd08:1::/32"),
		},
		{
			name:       "slot0-has-narrower",
			accepted:   prefixes("10.0.0.0/8", "fd07::/16"),
			slot0:      prefixes("10.7.0.0/16", "10.8.1.1/32", "fd07::/32"),
			host:       prefixes("10.7.0.0/16", "10.1.0.0/24"),
			wantRoutes: prefixes("10.0.0.0/8", "fd07::/16"),
			wantThrow:  prefixes("10.7.0.0/16", "10.8.1.1/32", "fd07::/32", "10.1.0.0/24"),
		},
		{
			name:              "halves-of-slot0s",
			accepted:          prefixes("10.7.0.0/17", "10.7.128.0/17", "fd07::/33", "fd07:0:8000::/33"),
			slot0:             prefixes("10.7.0.0/16", "fd07::/32"),
			wantHiddenBySlot0: prefixes("10.7.0.0/17", "10.7.128.0/17", "fd07::/33", "fd07:0:8000::/33"),
		},
		{
			name:       "slot0-has-exit-node",
			accepted:   prefixes("10.0.0.0/8", "8.8.8.0/24", "fd07::/16", "2001:db8:1::/48"),
			slot0:      prefixes("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1", "8000::/1", "2000::/3"),
			wantRoutes: prefixes("10.0.0.0/8", "8.8.8.0/24", "fd07::/16", "2001:db8:1::/48"),
		},
		{
			name:              "slot0-has-all-private-networks",
			accepted:          prefixes("10.0.0.0/8", "fd07::/16"),
			slot0:             prefixes("10.0.0.0/8", "fc00::/7"),
			wantHiddenBySlot0: prefixes("10.0.0.0/8", "fd07::/16"),
		},
		{
			name:       "vpn-default-route",
			accepted:   prefixes("10.0.0.0/8", "192.168.0.0/16", "8.8.8.0/24", "2001:db8:1::/48"),
			host:       prefixes("0.0.0.0/1", "128.0.0.0/1", "8.0.0.0/7", "2000::/3", "::/1", "8000::/1"),
			wantRoutes: prefixes("10.0.0.0/8", "192.168.0.0/16", "8.8.8.0/24", "2001:db8:1::/48"),
		},
		{
			name:       "gateway-and-DNS-servers",
			accepted:   prefixes("10.0.0.0/8", "10.9.0.0/16", "8.8.8.0/24", "fd00:1::/32"),
			host:       prefixes("0.0.0.0/0", "::/0", "10.1.0.0/16"),
			hostNeeds:  []string{"10.1.0.1", "10.9.0.53", "8.8.8.8", "1.1.1.1", "240.36.100.100", "127.0.0.53", "10.9.0.53", "fd00:1::53", "fe80::1"},
			wantRoutes: prefixes("10.0.0.0/8", "10.9.0.0/16", "8.8.8.0/24", "fd00:1::/32"),
			wantThrow:  prefixes("10.1.0.0/16", "10.9.0.53/32", "8.8.8.8/32", "fd00:1::53/128"),
		},
		{
			name:             "only-the-DNS-server",
			accepted:         prefixes("10.9.0.53/32", "10.9.0.54/32", "fd00:1::53/128"),
			host:             prefixes("0.0.0.0/0", "::/0"),
			hostNeeds:        []string{"10.9.0.53", "fd00:1::53"},
			wantRoutes:       prefixes("10.9.0.54/32"),
			wantHiddenByNeed: prefixes("10.9.0.53/32", "fd00:1::53/128"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantHidden := map[netip.Prefix]string{}
			for _, p := range tt.wantHiddenBySlot0 {
				wantHidden[p] = "the main tailnet has its own route"
			}
			for _, p := range tt.wantHiddenByHost {
				wantHidden[p] = "this host has its own route"
			}
			for _, p := range tt.wantHiddenByNeed {
				wantHidden[p] = "it is this host's gateway or DNS server"
			}
			var hostNeeds []netip.Addr
			for _, s := range tt.hostNeeds {
				hostNeeds = append(hostNeeds, netip.MustParseAddr(s))
			}
			routes, throw, hidden := slotTableRoutes(tt.accepted, tt.slot0, tt.host, hostNeeds)
			if !slices.Equal(routes, tt.wantRoutes) || !slices.Equal(throw, tt.wantThrow) || !maps.Equal(hidden, wantHidden) {
				t.Errorf("got routes %v, throw %v, hidden %v\nwant routes %v, throw %v, hidden %v",
					routes, throw, hidden, tt.wantRoutes, tt.wantThrow, wantHidden)
			}
		})
	}
}

func prefixes(s ...string) (ret []netip.Prefix) {
	for _, s := range s {
		ret = append(ret, netip.MustParsePrefix(s))
	}
	return ret
}
