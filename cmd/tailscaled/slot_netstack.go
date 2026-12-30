// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"context"
	"net"
	"net/netip"

	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/netstack"
)

// setUpSlotNetstack sets how tailscaled's own network stack works in an extra
// slot. It must run before the stack starts.
func setUpSlotNetstack(ns *netstack.Impl, dialer *tsdial.Dialer, sys *tsd.System) {
	useNetstackForTailnet(ns, dialer, sys)

	// After tailscaled's own services, such as "tailscale serve", there are only
	// connections of tailscaled to this host's own address in the tailnet, and
	// datagrams for sockets that it has closed. The stack would pass both on to a
	// port on the host's loopback interface.
	ns.GetTCPHandlerForFlow = func(src, dst netip.AddrPort) (_ func(net.Conn), intercept bool) {
		return nil, true
	}
	ns.GetUDPHandlerForFlow = func(src, dst netip.AddrPort) (_ func(nettype.ConnPacketConn), intercept bool) {
		return nil, true
	}
}

// useNetstackForTailnet makes tailscaled's own connections to the tailnet, such as
// those to its DNS servers, go straight there. An ordinary socket would connect
// to whatever has the same address in the main tailnet or on the LAN.
func useNetstackForTailnet(ns *netstack.Impl, dialer *tsdial.Dialer, sys *tsd.System) {
	// Without this, the kernel would get the replies.
	ns.CheckLocalTransportEndpoints = true

	// Connections may use the addresses that the host sees, too.
	inTailnet := func(ap netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(slot.FromHost(ap.Addr()), ap.Port())
	}
	dialer.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		c, err := ns.DialContextTCP(ctx, inTailnet(dst))
		if err != nil {
			return nil, err // and not a non-nil net.Conn with a nil pointer
		}
		return c, nil
	}
	dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		c, err := ns.DialContextUDP(ctx, inTailnet(dst))
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	var routes interface{ hasRoute(netip.Addr) bool }
	if r, ok := sys.Router.GetOK(); ok {
		routes, _ = r.(interface{ hasRoute(netip.Addr) bool })
	}
	dialer.UseNetstackForIP = func(ip netip.Addr) bool {
		// All that isn't on the internet goes to the tailnet, whether that
		// has a route for it or not.
		return !isPublic(ip) || routes != nil && routes.hasRoute(ip)
	}
}
