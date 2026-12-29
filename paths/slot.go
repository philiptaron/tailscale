// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package paths

import "fmt"

// SlotSocket returns the path of the socket of the tailscaled that runs the
// given tailnet slot. Slot 0 is the host's main tailnet, whose tailscaled uses
// the default socket.
func SlotSocket(slot int) string {
	if slot == 0 {
		return DefaultTailscaledSocket()
	}
	return fmt.Sprintf("/run/tailscale-%d/tailscaled.sock", slot)
}

// SlotStateDir returns the directory in which the tailscaled that runs the
// given tailnet slot keeps its state.
func SlotStateDir(slot int) string {
	if slot == 0 {
		return DefaultTailscaledStateDir()
	}
	return fmt.Sprintf("/var/lib/tailscale-%d", slot)
}
