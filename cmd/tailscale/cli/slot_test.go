// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package cli

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
	"tailscale.com/tstest"
)

func TestCutSlot(t *testing.T) {
	for _, tt := range []struct {
		args string
		slot tsaddr.Slot
		rest string
	}{
		{"", 0, ""},
		{"status", 0, "status"},
		{"--slot=0 status", 0, "status"},
		{"--slot=1 status", 1, "status"},
		{"-slot=1 status", 1, "status"},
		{"--slot 1 status", 1, "status"},
		{"status --slot=1", 1, "status"},
		{"STATUS --slot=1", 1, "STATUS"},
		{"status --slot 63 --json", 63, "status --json"},
		{"status --json --slot=1", 1, "status --json"},
		{"--slot=1 up --slot=1", 1, "up"},
		{"up --hostname x --slot=2 --ssh", 2, "up --hostname x --ssh"},
		{"up --hostname --slot --slot=2", 2, "up --hostname --slot"}, // a strange name
		{"--socket /x ip -4 peer", 0, "--socket /x ip -4 peer"},
		{"exit-node --slot=1 list", 1, "exit-node list"},
		{"exit-node list --slot=1 --filter=x", 1, "exit-node list --filter=x"},
		{"ping --slot=1 host", 1, "ping host"},
		{"ping -- --slot=1", 0, "ping -- --slot=1"},
		{"ping host -- --slot=1", 0, "ping host -- --slot=1"},
		{"file cp --slot=1 - host:", 1, "file cp - host:"},
		{"ssh --slot=1 host ls --slot=9", 1, "ssh host ls --slot=9"},
		{"ssh host tailscale down --slot=9", 0, "ssh host tailscale down --slot=9"},
		{"ssh host -- --slot=9", 0, "ssh host -- --slot=9"},
		{"ssh host", 0, "ssh host"},
		{"nosuchcommand", 0, "nosuchcommand"},
		{"status --nosuchflag --slot=1", 1, "status --nosuchflag"},
	} {
		slot, rest, err := cutSlot(newRootCmd(), strings.Fields(tt.args))
		if got := strings.Join(rest, " "); err != nil || slot != tt.slot || got != tt.rest {
			t.Errorf("%q: slot %d, %q, %v; want slot %d, %q", tt.args, slot, got, err, tt.slot, tt.rest)
		}
	}

	for _, tt := range []struct{ args, wantErr string }{
		{"up --slot", "needs a number"},
		{"up --slot=", "invalid slot"},
		{"--slot=64 up", "invalid slot"},
		{"--slot=-1 up", "invalid slot"},
		{"--slot up", "invalid slot"},
		{"--slot=1 up --slot=2", "given twice, as 1 and 2"},
		{"--slot=0 up --slot=2", "given twice, as 0 and 2"},
		{"ping host --slot=1", `must come before "host"`},
		{"file cp f host: --slot 1", `must come before "f"`},
		{"ssh host --slot=1", `must come before "host"`},
		{"ssh host --slot 1 ls", `must come before "host"`},
		{"--socket /x --slot=3 ip -4 peer", "can't be used together"},
		{"--slot=3 --socket=/x ip", "can't be used together"},
		{"--socket=/x ip --slot=3", "can't be used together"},
	} {
		if slot, rest, err := cutSlot(newRootCmd(), strings.Fields(tt.args)); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%q: slot %d, %q, %v; want an error with %q", tt.args, slot, rest, err, tt.wantErr)
		}
	}
}

// TestSlotEverySubcommand checks that --slot works before and after each
// subcommand, and that none has a --slot of its own.
func TestSlotEverySubcommand(t *testing.T) {
	n := 0
	walkCommands(newRootCmd(), func(w cmdWalk) bool {
		n++
		path := strings.Fields(w.Path())[1:] // without "tailscale"
		for _, args := range [][]string{append([]string{"--slot=1"}, path...), append(slices.Clone(path), "--slot=1")} {
			if slot, rest, err := cutSlot(newRootCmd(), args); err != nil || slot != 1 || !slices.Equal(rest, path) {
				t.Errorf("%q: slot %d, %q, %v; want slot 1, %q", args, slot, rest, err, path)
			}
		}
		if w.FlagSet != nil && w.FlagSet.Lookup("slot") != nil {
			t.Errorf("%s has its own --slot", w.Path())
		}
		return true
	})
	if n < 50 {
		t.Errorf("found only %d subcommands", n)
	}
}

func TestSlotSocket(t *testing.T) {
	socket, only := localClient.Socket, localClient.UseSocketOnly
	t.Cleanup(func() { localClient.Socket, localClient.UseSocketOnly = socket, only })
	tstest.Replace(t, &Stdout, io.Discard)

	for _, tt := range []struct {
		args   string
		socket string
		only   bool
	}{
		{"version", paths.DefaultTailscaledSocket(), false},
		{"--slot=0 version", paths.DefaultTailscaledSocket(), false},
		{"--slot=1 version", "/run/tailscale-1/tailscaled.sock", true},
		{"version --slot=2", "/run/tailscale-2/tailscaled.sock", true},
		{"--socket=/x version", "/x", true},
	} {
		localClient.Socket, localClient.UseSocketOnly = socket, only
		if err := RunWithContext(context.Background(), strings.Fields(tt.args)); err != nil {
			t.Errorf("%q: %v", tt.args, err)
		}
		if localClient.Socket != tt.socket || localClient.UseSocketOnly != tt.only {
			t.Errorf("%q: socket %q, only = %v; want %q, %v", tt.args, localClient.Socket, localClient.UseSocketOnly, tt.socket, tt.only)
		}
	}
}
