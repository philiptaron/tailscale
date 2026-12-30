// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package main

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
)

func init() {
	netmon.HookFilterInterfaces.Set(interfacesForSlot)
}

// interfacesForSlot returns the host's interfaces without those of other slots.
// Otherwise tailscaled would offer their addresses to this tailnet's peers as
// ways to reach this host, and would take a change to them for a change of
// network.
//
// An extra slot's own interface has the addresses under which the host sees the
// slot. They're shown as the tailnet's, which tailscaled knows not to offer.
func interfacesForSlot(ifs []netmon.Interface) ([]netmon.Interface, error) {
	ifs = slices.DeleteFunc(ifs, func(i netmon.Interface) bool { return isOtherSlotInterface(i.Name) })
	if slot == 0 {
		return ifs, nil
	}
	for i, iface := range ifs {
		if isOwnInterface(iface.Name) {
			addrs, err := iface.Addrs()
			if err != nil {
				return nil, err
			}
			ifs[i].AltAddrs = tailnetAddrs(slot, addrs)
		}
	}
	return ifs, nil
}

// tailnetAddrs returns the addresses of a slot's interface as its tailnet knows
// them.
func tailnetAddrs(s tsaddr.Slot, addrs []net.Addr) []net.Addr {
	ret := make([]net.Addr, 0, len(addrs)) // non-nil, even if empty
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				a = &net.IPNet{IP: s.FromHost(ip.Unmap()).AsSlice(), Mask: n.Mask}
			}
		}
		ret = append(ret, a)
	}
	return ret
}

// isOtherSlotInterface reports whether name is the interface of a slot other
// than this tailscaled's.
func isOtherSlotInterface(name string) bool {
	s, ok := tsaddr.SlotOfInterface(name)
	return ok && s != slot && !isOwnInterface(name)
}

// isOwnInterface reports whether the named interface is this tailscaled's, or the
// one that it was told to use if it has none yet.
func isOwnInterface(name string) bool {
	if own, err := netmon.TailscaleInterfaceName(); err == nil {
		return name == own // --tun=tailscale%d lets the kernel pick the number
	}
	return slices.Contains(strings.Split(args.tunname, ","), name)
}
