// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package paths

import "testing"

func TestSlotPaths(t *testing.T) {
	for _, tt := range []struct {
		slot             int
		socket, stateDir string
	}{
		{0, DefaultTailscaledSocket(), DefaultTailscaledStateDir()},
		{1, "/run/tailscale-1/tailscaled.sock", "/var/lib/tailscale-1"},
		{63, "/run/tailscale-63/tailscaled.sock", "/var/lib/tailscale-63"},
	} {
		if got := SlotSocket(tt.slot); got != tt.socket {
			t.Errorf("SlotSocket(%d) = %q; want %q", tt.slot, got, tt.socket)
		}
		if got := SlotStateDir(tt.slot); got != tt.stateDir {
			t.Errorf("SlotStateDir(%d) = %q; want %q", tt.slot, got, tt.stateDir)
		}
	}
}
