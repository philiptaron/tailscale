// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"

	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
)

// restrictControlServer keeps the control server of an extra slot from having
// this host send requests of its choice, for example to services on the LAN that
// trust everyone there.
func restrictControlServer() {
	controlclient.HookFilterMapResponse.Set(filterMapResponse)
	controlclient.HookCheckRedirect.Set(func(req *http.Request, _ []*http.Request) error {
		return fmt.Errorf("the control server says that it is at %s://%s, but an extra slot doesn't follow it there; if that is right, use it with --login-server", req.URL.Scheme, req.URL.Host)
	})
}

// filterMapResponse removes from r what would make this host send requests that
// have more of the control server's choice in them than where they go.
func filterMapResponse(r *tailcfg.MapResponse) {
	// This is a request for any URL, or to report a ping's result to one.
	r.PingRequest = nil

	if r.DERPMap == nil {
		return
	}
	for _, region := range r.DERPMap.Regions {
		if region == nil {
			continue
		}
		region.Nodes = slices.DeleteFunc(region.Nodes, func(n *tailcfg.DERPNode) bool {
			// tailscaled puts these into URLs as they are, so they
			// could contain a path.
			return n == nil || !isHost(n.HostName) || !isIPOrNone(n.IPv4) || !isIPOrNone(n.IPv6)
		})
		for _, n := range region.Nodes {
			// Any TLS server would do.
			n.InsecureForTests = false
		}
	}
}

func isHost(s string) bool {
	return isIP(s) || dnsname.ValidHostname(s) == nil
}

// isIP reports whether s is an IP address without a zone, which can be any
// string.
func isIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Zone() == ""
}

// isIPOrNone reports whether s is a sensible IPv4 or IPv6 field of a
// [tailcfg.DERPNode].
func isIPOrNone(s string) bool {
	return isIP(s) || s == "" || s == "none"
}
