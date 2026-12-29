// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"slices"

	"github.com/godbus/dbus/v5"
	"tailscale.com/net/tsaddr"
)

// slotLinkName is [ifaceNameByIndex], except in tests.
var slotLinkName = ifaceNameByIndex

// withoutSlotLinks removes the links of extra tailnet slots from the value of
// resolved's DNS or Domains property, an array of structures that start with the
// index of an interface. The DNS server and search domains of such a link are
// that slot's, not part of the host's base configuration.
func withoutSlotLinks(prop dbus.Variant) dbus.Variant {
	entries, ok := prop.Value().([][]any)
	if !ok {
		return prop
	}
	return dbus.MakeVariantWithSignature(slices.DeleteFunc(entries, func(e []any) bool {
		if len(e) == 0 {
			return false
		}
		ifIndex, ok := e[0].(int32)
		return ok && isSlotLink(ifIndex)
	}), prop.Signature())
}

// isSlotLink reports whether the interface with the given index belongs to an
// extra tailnet slot.
func isSlotLink(ifIndex int32) bool {
	name, err := slotLinkName(int(ifIndex))
	if err != nil {
		return false
	}
	s, ok := tsaddr.SlotOfInterface(name)
	return ok && s > 0
}
