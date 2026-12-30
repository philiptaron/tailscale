// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net/netip"

	"tailscale.com/net/tsaddr"
)

// stubResolver is where systemd-resolved answers this host's programs.
var stubResolver = netip.AddrFrom4([4]byte{127, 0, 0, 53})

// isPublic reports whether ip is an address on the internet.
func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	switch {
	case !ip.IsGlobalUnicast() || ip.IsPrivate() || tsaddr.IsTailscaleIP(ip):
		return false
	case ip.Is4():
		return !netip.MustParsePrefix("0.0.0.0/8").Contains(ip) && !netip.MustParsePrefix("240.0.0.0/4").Contains(ip)
	}
	return netip.MustParsePrefix("2000::/3").Contains(ip)
}
