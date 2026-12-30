// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package cli

import (
	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/net/tsaddr"
)

type slotLogin struct {
	slot  tsaddr.Slot
	given bool
}

// addSlotLogin isn't called, because applySlot does nothing on this platform.
func addSlotLogin(*ffcli.Command, []string) *slotLogin { panic("unreachable") }
