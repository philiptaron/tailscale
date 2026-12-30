// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"net/netip"
	"slices"

	"tailscale.com/net/tsaddr"
	"tailscale.com/util/mak"
)

// otherTailnets are the addresses that this host uses for tailnets. No subnet
// route may take them, in whole or in part.
var otherTailnets = []netip.Prefix{
	tsaddr.CGNATRange(),
	tsaddr.TailscaleULARange(),
	// For extra slots. See [tsaddr.Slot].
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fd7a:115c:a200::/40"),
}

var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// contains reports whether outer contains all of inner.
func contains(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

// inTailnetRange reports whether p is for addresses in the slot's tailnet. The
// slot's own two routes cover those.
func inTailnetRange(p netip.Prefix) bool {
	return contains(tsaddr.CGNATRange(), p) || contains(tsaddr.TailscaleULARange(), p)
}

// whyRefuseRoute returns why an extra slot doesn't accept a subnet route from
// its tailnet, or an empty string if it does. A tailnet's control server can
// send any routes it likes, even if the user has turned subnet routes off.
func whyRefuseRoute(p netip.Prefix) string {
	overlaps := func(o netip.Prefix) bool { return o.Overlaps(p) }
	within := func(o netip.Prefix) bool { return contains(o, p) }
	maxPublic := 24
	if p.Addr().Is6() {
		maxPublic = 48
	}
	switch {
	case p.Addr().Is4In6():
		return "it has IPv4 addresses in the form of IPv6 ones"
	case p.Bits() == 0:
		return "only the main tailnet can use an exit node"
	case slices.ContainsFunc(otherTailnets, overlaps):
		return "it overlaps the addresses of tailnets"
	case slices.ContainsFunc(privateNetworks, within):
		return ""
	case !isPublic(p.Addr()):
		return "it is neither a private nor a public network"
	case p.Bits() < maxPublic:
		return "it is too large for a public network"
	}
	return ""
}

// isSpecific reports whether a route that isn't the slot's own is for some
// network, rather than for a large part of the internet. An exit node has a
// default route, and some VPN clients replace that by a few of the latter.
func isSpecific(p netip.Prefix) bool {
	if slices.ContainsFunc(privateNetworks, func(o netip.Prefix) bool { return contains(o, p) }) {
		return true
	}
	if p.Addr().Is4() {
		return p.Bits() >= 8
	}
	return p.Bits() >= 16
}

// slotTableRoutes returns what belongs in an extra slot's routing table for the
// subnet routes that it accepts. Those of slot 0, the main tailnet, come before
// them, and so do networks that the host itself has a route to.
//
// The same goes for hostNeeds, which are the addresses of the host's gateways and
// DNS servers. Often the host reaches those with no more than a default route.
//
// Such other routes within an accepted one become throw routes, which make the
// kernel go on to the next table. Accepted routes within such another one, or for
// the same network, are left out, and returned in hidden with the reason.
func slotTableRoutes(accepted, slot0, host []netip.Prefix, hostNeeds []netip.Addr) (routes, throw []netip.Prefix, hidden map[netip.Prefix]string) {
	for _, a := range accepted {
		covers := func(o netip.Prefix) bool { return isSpecific(o) && contains(o, a) }
		switch {
		// The kernel looks at slot 0's routes first.
		case slices.ContainsFunc(slot0, covers):
			mak.Set(&hidden, a, "the main tailnet has its own route")
		case slices.ContainsFunc(host, covers):
			mak.Set(&hidden, a, "this host has its own route")
		case a.IsSingleIP() && slices.Contains(hostNeeds, a.Addr()):
			mak.Set(&hidden, a, "it is this host's gateway or DNS server")
		default:
			routes = append(routes, a)
		}
	}
	for _, o := range slices.Concat(slot0, host) {
		if slices.ContainsFunc(routes, func(a netip.Prefix) bool { return contains(a, o) }) && !slices.Contains(throw, o) {
			throw = append(throw, o)
		}
	}
	for _, ip := range hostNeeds {
		has := func(p netip.Prefix) bool { return p.Contains(ip) }
		if slices.ContainsFunc(routes, has) && !slices.ContainsFunc(throw, has) {
			throw = append(throw, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return routes, throw, hidden
}
