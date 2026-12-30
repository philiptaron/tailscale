// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"log"

	"tailscale.com/feature"
	"tailscale.com/net/tsaddr"
)

// slot is the tailnet slot that this tailscaled runs. It is 0, for the host's main
// tailnet, unless --slot says otherwise.
var slot tsaddr.Slot

// hookUseSlot prepares this process to run an extra slot. It is set in builds
// that have the --slot flag.
var hookUseSlot feature.Hook[func(tsaddr.Slot) error]

// applySlot makes the changes that --slot asks for. It must run after the flags
// are parsed and before anything uses them. Without --slot it does nothing.
func applySlot() {
	if slot == 0 {
		return
	}
	if err := hookUseSlot.Get()(slot); err != nil {
		log.SetFlags(0)
		log.Fatalf("tailscaled --slot=%d: %v", slot, err)
	}
}
