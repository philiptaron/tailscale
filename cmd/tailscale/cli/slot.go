// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
)

// applySlot handles --slot, which picks the tailnet that a command is about on
// a Linux host that has joined several. It returns args without --slot, and
// points localClient at the slot's tailscaled.
//
// --slot isn't an ordinary flag of each subcommand because "tailscale up"
// compares all its flags to the current settings.
func applySlot(root *ffcli.Command, args []string) ([]string, error) {
	if runtime.GOOS != "linux" {
		return args, nil
	}
	// Only for --help and shell completion.
	root.FlagSet.Int("slot", 0, fmt.Sprintf("tailnet slot to use, 0 to %d, where 0 is the main tailnet; also works after a subcommand", tsaddr.MaxSlot))

	slot, args, err := cutSlot(root, args)
	if err != nil {
		return nil, err
	}
	if slot > 0 {
		localClient.Socket = paths.SlotSocket(int(slot))
		localClient.UseSocketOnly = true
	}
	return args, nil
}

// cutSlot removes --slot from args, wherever it stands among the subcommands of
// root and their flags. Without one, it returns slot 0.
func cutSlot(root *ffcli.Command, args []string) (_ tsaddr.Slot, rest []string, _ error) {
	var slot tsaddr.Slot
	given, socket := false, false
	cmd := root
	for len(args) > 0 {
		arg := args[0]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			i := slices.IndexFunc(cmd.Subcommands, func(c *ffcli.Command) bool { return strings.EqualFold(c.Name, arg) })
			if i < 0 {
				// From here on, args aren't flags. A --slot would do
				// nothing, and the command would go to slot 0.
				look := args
				if cmd.Name == "ssh" {
					// What follows the host is a remote command,
					// which can't start with a flag but can have
					// a --slot of its own.
					look = args[:min(2, len(args))]
				}
				if hasSlotFlag(look) {
					return 0, nil, fmt.Errorf("--slot must come before %q", arg)
				}
				break
			}
			cmd = cmd.Subcommands[i]
			rest, args = append(rest, arg), args[1:]
			continue
		}

		name, val, hasVal := strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
		n := 1 // number of args that this flag takes up
		if !hasVal && (name == "slot" || takesValue(cmd, name)) {
			n = 2
		}
		if name != "slot" {
			socket = socket || cmd == root && name == "socket"
			n = min(n, len(args))
			rest, args = append(rest, args[:n]...), args[n:]
			continue
		}
		if n > len(args) {
			return 0, nil, errors.New("--slot needs a number")
		}
		if n == 2 {
			val = args[1]
		}
		s, err := tsaddr.ParseSlot(val)
		if err != nil {
			return 0, nil, fmt.Errorf("--slot: %w", err)
		}
		if given && s != slot {
			return 0, nil, fmt.Errorf("--slot is given twice, as %d and %d", slot, s)
		}
		slot, given = s, true
		args = args[n:]
	}
	if given && socket {
		// Messages would name the slot, but the command would go to
		// whatever is at the socket.
		return 0, nil, errors.New("--slot and --socket can't be used together")
	}
	return slot, append(rest, args...), nil
}

// hasSlotFlag reports whether args has a --slot before any "--".
func hasSlotFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if name, _, _ := strings.Cut(arg, "="); name == "--slot" || name == "-slot" {
			return true
		}
	}
	return false
}

// takesValue reports whether cmd has the named flag, and it isn't a boolean one.
func takesValue(cmd *ffcli.Command, name string) bool {
	if cmd.FlagSet == nil {
		return false
	}
	f := cmd.FlagSet.Lookup(name)
	if f == nil {
		return false
	}
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return !ok || !b.IsBoolFlag()
}
