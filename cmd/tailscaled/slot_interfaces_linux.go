// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package main

import (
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
func interfacesForSlot(ifs []netmon.Interface) ([]netmon.Interface, error) {
	return slices.DeleteFunc(ifs, func(i netmon.Interface) bool { return isOtherSlotInterface(i.Name) }), nil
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
