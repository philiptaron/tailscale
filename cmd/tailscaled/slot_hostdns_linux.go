// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"net/netip"
	"slices"

	"tailscale.com/net/dns/resolvconffile"
)

// hostDNSFiles are files in the format of resolv.conf that can list the host's DNS
// servers. Which of them do depends on the programs that the host uses.
var hostDNSFiles = []string{
	resolvconffile.Path,
	"/etc/resolv.pre-tailscale-backup.conf", // while slot 0 has replaced that one
	"/run/systemd/resolve/resolv.conf",
	"/run/NetworkManager/no-stub-resolv.conf",
}

// hostDNSServers returns the addresses of the host's DNS servers. That can include
// an extra slot's own server, but no subnet route is for its address.
func hostDNSServers() []netip.Addr {
	var ret []netip.Addr
	for _, name := range hostDNSFiles {
		conf, err := resolvconffile.ParseFile(name)
		if err != nil {
			continue // Most hosts don't have all of them.
		}
		for _, ip := range conf.Nameservers {
			ret = append(ret, ip.WithZone("").Unmap())
		}
	}
	slices.SortFunc(ret, netip.Addr.Compare)
	return slices.Compact(ret)
}
