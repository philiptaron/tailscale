// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"slices"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
)

var slotSocket = paths.SlotSocket // except in tests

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

	login := addSlotLogin(root, args)
	slot, given, args, err := cutSlot(root, args)
	if err != nil {
		return nil, err
	}
	login.slot, login.given = slot, given
	if len(args) > 1 && args[0] == "completion" && args[1] == "__complete" {
		slot, args = cutSlotForCompletion(root, args)
	}
	if slot > 0 {
		useSlot(root, slot)
		refuseInSlot(root)
		useSlotAddrs(root, slot, args)
		addSlotDNSUse(root, slot)
	}
	return args, nil
}

// useSlot makes the command that is running be about an extra slot.
func useSlot(root *ffcli.Command, slot tsaddr.Slot) {
	localClient.Socket = slotSocket(int(slot))
	localClient.UseSocketOnly = true
	localClient.Transport = newSlotTransport(slot, localClient.Socket)
	nameSlotInOutput(root, slot)
}

// refuseInSlot makes the commands and flags that an extra slot doesn't support
// return an error that says what to do instead.
//
// This only saves the user from settings that would do nothing. The protection
// is in the slot's router, which ignores default routes and advertised routes.
func refuseInSlot(root *ffcli.Command) {
	const leaveOut = "to do that, leave out --slot"
	refuse := func(c *ffcli.Command, msg string) {
		c.Exec = func(context.Context, []string) error { return errors.New(msg) }
		c.Subcommands = nil
	}
	for i, c := range root.Subcommands {
		c := *c // because the original can be a global variable
		root.Subcommands[i] = &c
		switch c.Name {
		case "exit-node":
			refuse(&c, "only the main tailnet can use an exit node; "+leaveOut)
		case "switch":
			// Without this, a slot that doesn't use its login could neither
			// connect nor be freed. Logging out needs the login in use.
			exec := c.Exec
			c.Subcommands = nil
			c.Exec = func(ctx context.Context, args []string) error {
				current, _, err := localClient.ProfileStatus(ctx)
				if err != nil {
					return err
				}
				if current.ID != "" {
					return errors.New("an extra slot has only one account; to use another one, run 'tailscale logout' and then 'tailscale login'")
				}
				return exec(ctx, args)
			}
		case "update":
			refuse(&c, "an update is for all tailnets on this host; to do that, leave out --slot")
		case "up", "login", "set":
			exec := c.Exec
			c.Exec = func(ctx context.Context, args []string) error {
				if err := refuseFlagsInSlot(c.FlagSet, leaveOut); err != nil {
					return err
				}
				return exec(ctx, args)
			}
		}
	}
}

// refuseFlagsInSlot returns an error if a flag that an extra slot doesn't support
// was given. The advice is what to do about it.
func refuseFlagsInSlot(fs *flag.FlagSet, advice string) error {
	for _, f := range []struct{ name, use string }{
		{"exit-node", "use an exit node"},
		{"exit-node-allow-lan-access", "use an exit node"},
		{"advertise-exit-node", "offer an exit node"},
		{"advertise-connector", "offer an app connector"},
		{"advertise-routes", "advertise routes"},
		{"webclient", "offer the web interface"},
	} {
		given := fs.Lookup(f.name)
		if given == nil {
			continue // Not all commands have all flags.
		}
		// Clearing a setting is fine.
		if v := given.Value.String(); v != "" && v != "false" {
			return fmt.Errorf("--%s: only the main tailnet can %s; %s", f.name, f.use, advice)
		}
	}
	return nil
}

// cutSlot removes --slot from args, wherever it stands among the subcommands of
// root and their flags. Without one, it returns slot 0.
func cutSlot(root *ffcli.Command, args []string) (slot tsaddr.Slot, given bool, rest []string, _ error) {
	socket := false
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
					return 0, false, nil, fmt.Errorf("--slot must come before %q", arg)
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
			return 0, false, nil, errors.New("--slot needs a number")
		}
		if n == 2 {
			val = args[1]
		}
		s, err := tsaddr.ParseSlot(val)
		if err != nil {
			return 0, false, nil, fmt.Errorf("--slot: %w", err)
		}
		if given && s != slot {
			return 0, false, nil, fmt.Errorf("--slot is given twice, as %d and %d", slot, s)
		}
		slot, given = s, true
		args = args[n:]
	}
	if given && socket {
		// Messages would name the slot, but the command would go to
		// whatever is at the socket.
		return 0, false, nil, errors.New("--slot and --socket can't be used together")
	}
	return slot, given, append(rest, args...), nil
}

// cutSlotForCompletion is cutSlot for "completion __complete -- words...", which
// shells run to complete the last of the words. Suggestions such as the names of
// peers come from the slot that those words name.
func cutSlotForCompletion(root *ffcli.Command, args []string) (_ tsaddr.Slot, rest []string) {
	start := slices.Index(args, "--") + 1
	last := len(args) - 1
	if start == 0 || start > last {
		return 0, args
	}
	slot, _, words, err := cutSlot(root, args[start:last])
	if err != nil {
		return 0, args // The command line isn't finished.
	}
	return slot, slices.Concat(args[:start], words, args[last:])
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

// slotNamer makes messages name an extra slot. Many of them suggest a command,
// and without --slot that command would change the main tailnet.
type slotNamer struct {
	slot     tsaddr.Slot
	commands []string // that --slot matters to
}

// outputSlot is set if the command that is running is about an extra slot.
var outputSlot *slotNamer

// nameSlotInOutput makes all output name the slot, except what commands write to
// [os.Stdout] themselves, which is mostly data. For errors, RunWithContext calls
// nameSlotInError.
func nameSlotInOutput(root *ffcli.Command, slot tsaddr.Slot) {
	n := &slotNamer{slot: slot}
	for _, c := range root.Subcommands {
		switch c.Name {
		case "update", "version", "licenses", "completion":
		default:
			n.commands = append(n.commands, c.Name)
		}
	}
	outputSlot = n
	Stdout = slotWriter{n, Stdout}
	Stderr = slotWriter{n, Stderr}
	log.SetOutput(slotWriter{n, log.Writer()})
}

// name adds --slot to the tailscale commands in s, except to those that have one.
func (n *slotNamer) name(s string) string {
	const prog = "tailscale "
	var out strings.Builder
	for {
		i := strings.Index(s, prog)
		if i < 0 {
			out.WriteString(s)
			return out.String()
		}
		wordStart := i == 0 || !isAlphanumeric(s[i-1])
		out.WriteString(s[:i+len(prog)])
		s = s[i+len(prog):]

		cmdLine := s
		if i := strings.IndexAny(s, "\n'`\""); i >= 0 {
			cmdLine = s[:i]
		}
		cmd := cmdLine
		if i := strings.IndexFunc(cmdLine, func(r rune) bool { return r != '-' && (r < 'a' || r > 'z') }); i >= 0 {
			cmd = cmdLine[:i]
		}
		if wordStart && slices.Contains(n.commands, cmd) && !strings.Contains(cmdLine, "--slot") {
			fmt.Fprintf(&out, "--slot=%d ", n.slot)
		}
	}
}

func isAlphanumeric(b byte) bool {
	return '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

type slotWriter struct {
	n *slotNamer
	w io.Writer
}

func (w slotWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.w, w.n.name(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// nameSlotInError makes *err name the slot that the command was about.
func nameSlotInError(err *error) {
	n := outputSlot
	if *err == nil || n == nil {
		return
	}
	if oe, ok := errors.AsType[*net.OpError](*err); ok && oe.Op == "dial" && oe.Net == "unix" {
		// The usual hint is about tailscaled.service, which runs slot 0.
		*err = fmt.Errorf("can't reach the tailscaled of slot %d; if it isn't running, try: sudo systemctl start tailscaled@%d\n%w", n.slot, n.slot, oe)
		return
	}
	*err = slotError{*err, n.name((*err).Error())}
}

// slotError is an error with another message.
type slotError struct {
	error
	msg string
}

func (e slotError) Error() string { return e.msg }
func (e slotError) Unwrap() error { return e.error }
