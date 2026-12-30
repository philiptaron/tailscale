// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/net/tstun"
	"tailscale.com/tsd"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/netstack"
)

// setUpSlotNetstack sets how tailscaled's own network stack works in an extra
// slot. It must run before the stack starts.
func setUpSlotNetstack(ns *netstack.Impl, dialer *tsdial.Dialer, sys *tsd.System) {
	useNetstackForTailnet(ns, dialer, sys)
	dialer.SetUserDialResolver(lookUpOnHost)
	refuseForwarding(sys.Tun.Get())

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
		// has a route for it or not. The exception is for DNS queries that
		// aren't for the tailnet.
		return !isPublic(ip) && ip != stubResolver || routes != nil && routes.hasRoute(ip)
	}
}

// lookUpOnHost looks up a name that isn't in the slot's tailnet, for "tailscale nc"
// and others. As without it, this host answers. So an address like those in the
// tailnet is that of a device in the main tailnet, but a connection would lead to
// the one that has it in the slot's.
func lookUpOnHost(ctx context.Context, network, host string, port uint16) ([]netip.AddrPort, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip"+strings.TrimLeft(network, "tcudp"), host) // ip, ip4 or ip6
	if err != nil {
		return nil, err
	}
	ret := make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if slot.ToHost(ip) != ip {
			// Without the address, which the tailscale command would take for
			// one in the slot.
			return nil, fmt.Errorf("%q is in the main tailnet on this host, not in slot %d", host, slot)
		}
		ret = append(ret, netip.AddrPortFrom(ip, port))
	}
	return ret, nil
}

// refuseForwarding drops packets from the tailnet that aren't for this host. Those
// for an address that stands for one in an IPv4 network, if this host advertises
// such routes, would otherwise be passed on by tailscaled itself.
func refuseForwarding(tun *tstun.Wrapper) {
	next := tun.PreFilterPacketInboundFromWireGuard
	tun.PreFilterPacketInboundFromWireGuard = func(p *packet.Parsed, t *tstun.Wrapper) filter.Response {
		if dst := p.Dst.Addr(); !tsaddr.IsTailscaleIP(dst) || tsaddr.TailscaleViaRange().Contains(dst) {
			return filter.DropSilently
		}
		if next == nil {
			return filter.Accept
		}
		return next(p, t)
	}
}
