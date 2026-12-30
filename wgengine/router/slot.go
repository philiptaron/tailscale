// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package router

import (
	"tailscale.com/feature"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

// HookNewSlotRouter and HookSlotCleanUp are set in a tailscaled that runs an
// extra tailnet slot (see [tailscale.com/net/tsaddr.Slot]). [New] and [CleanUp]
// then use them in place of [HookNewUserspaceRouter] and [HookCleanUp], which
// manage the routes and firewall rules of the host's main tailnet.
var (
	HookNewSlotRouter feature.Hook[func(NewOpts) (Router, error)]
	HookSlotCleanUp   feature.Hook[func(_ logger.Logf, _ *netmon.Monitor, ifName string)]
)

// slotOr returns the slot hook if it is set, and the stock one otherwise.
func slotOr[F any](slot, stock *feature.Hook[F]) *feature.Hook[F] {
	if slot.IsSet() {
		return slot
	}
	return stock
}
