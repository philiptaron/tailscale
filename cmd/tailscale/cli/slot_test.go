// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/client/local"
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
		slot, given, rest, err := cutSlot(newRootCmd(), strings.Fields(tt.args))
		if got := strings.Join(rest, " "); err != nil || slot != tt.slot || given != (tt.args != tt.rest) || got != tt.rest {
			t.Errorf("%q: slot %d, given: %v, %q, %v; want slot %d, %q", tt.args, slot, given, got, err, tt.slot, tt.rest)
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
		if slot, _, rest, err := cutSlot(newRootCmd(), strings.Fields(tt.args)); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%q: slot %d, %q, %v; want an error with %q", tt.args, slot, rest, err, tt.wantErr)
		}
	}
}

func TestCutSlotForCompletion(t *testing.T) {
	for _, tt := range []struct {
		args string
		slot tsaddr.Slot
		rest string
	}{
		{"status --slot=1 --js", 1, "status --js"},
		{"--slot 1 ping --slot=1 ho", 1, "ping ho"},
		{"status --slot=1", 0, "status --slot=1"}, // still being typed
		{"--slot 1", 0, "--slot 1"},
		{"st", 0, "st"},
		{"", 0, ""},
	} {
		prefix := []string{"completion", "__complete", "--descs=true", "--"}
		slot, rest := cutSlotForCompletion(newRootCmd(), slices.Concat(prefix, strings.Fields(tt.args)))
		if want := slices.Concat(prefix, strings.Fields(tt.rest)); slot != tt.slot || !slices.Equal(rest, want) {
			t.Errorf("completing %q: slot %d, %q; want slot %d, %q", tt.args, slot, rest, tt.slot, want)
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
			if slot, _, rest, err := cutSlot(newRootCmd(), args); err != nil || slot != 1 || !slices.Equal(rest, path) {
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

// restoreAfterSlot undoes what RunWithContext does with a --slot.
func restoreAfterSlot(t *testing.T) {
	t.Helper()
	tstest.Replace(t, &outputSlot, nil)
	tstest.Replace(t, &Stdout, io.Discard)
	tstest.Replace(t, &Stderr, io.Discard)
	logs := log.Writer()
	reset := func() {
		localClient = local.Client{Socket: paths.DefaultTailscaledSocket()}
		log.SetOutput(logs)
	}
	reset()
	t.Cleanup(reset)
}

func TestSlotSocket(t *testing.T) {
	restoreAfterSlot(t)
	socket, only := localClient.Socket, localClient.UseSocketOnly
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

func TestSlotNamer(t *testing.T) {
	restoreAfterSlot(t)
	nameSlotInOutput(newRootCmd(), 2)
	for _, tt := range []struct{ in, want string }{
		{"", ""},
		{"Stopped; run 'tailscale up' to log in", "Stopped; run 'tailscale --slot=2 up' to log in"},
		{"use `tailscale exit-node list --filter=` followed", "use `tailscale --slot=2 exit-node list --filter=` followed"},
		{"Use 'sudo tailscale set --operator=$USER' once.\n", "Use 'sudo tailscale --slot=2 set --operator=$USER' once.\n"},
		{"/usr/bin/tailscale down", "/usr/bin/tailscale --slot=2 down"},
		{"tailscale wait && tailscale ip", "tailscale --slot=2 wait && tailscale --slot=2 ip"},
		{"'tailscale up' or 'tailscale login'", "'tailscale --slot=2 up' or 'tailscale --slot=2 login'"},
		{"  tailscale up\n  tailscale down\n", "  tailscale --slot=2 up\n  tailscale --slot=2 down\n"},
		{`{"Health":["run 'tailscale up'"]}`, `{"Health":["run 'tailscale --slot=2 up'"]}`},
		// These name one already.
		{"tailscale logout --slot=1", "tailscale logout --slot=1"},
		{"tailscale --slot=1 logout", "tailscale --slot=1 logout"},
		// These are about the whole host.
		{"Run `tailscale update` or `tailscale set --auto-update`", "Run `tailscale update` or `tailscale --slot=2 set --auto-update`"},
		// These aren't commands.
		{"https://tailscale.com/s/up", "https://tailscale.com/s/up"},
		{"the tailscale daemon", "the tailscale daemon"},
		{"100.64.0.1  tailscale  up", "100.64.0.1  tailscale  up"},
		{"tailscale up-to-date", "tailscale up-to-date"},
		{"tailscaled up", "tailscaled up"},
		{"mytailscale up", "mytailscale up"},
		{"the tailscale ", "the tailscale "},
	} {
		if got := outputSlot.name(tt.in); got != tt.want {
			t.Errorf("name(%q) = %q; want %q", tt.in, got, tt.want)
		}
	}
}

// fakeTailscaled runs a server in place of tailscaled, for any slot. The function
// that it returns makes the arguments that run a command with it.
func fakeTailscaled(t *testing.T, h http.HandlerFunc) (argsFor func(slot, cmd string) []string) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	tstest.Replace(t, &slotSocket, func(int) string { return socket })
	return func(slot, cmd string) []string {
		args := strings.Fields(cmd)
		if slot == "0" {
			return append([]string{"--socket=" + socket}, args...)
		}
		return append([]string{"--slot=" + slot}, args...)
	}
}

// TestSlotInOutput checks all the ways in which a command can print a message.
func TestSlotInOutput(t *testing.T) {
	// It refuses almost everything.
	argsFor := fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/localapi/v0/status" {
			fmt.Fprint(w, `{"BackendState":"Running","Health":["run 'tailscale up' to log in"]}`)
			return
		}
		http.Error(w, "run 'tailscale set' first", http.StatusForbidden)
	})

	run := func(slot, cmd string) (stdout string, _ error) {
		restoreAfterSlot(t)
		var out bytes.Buffer
		Stdout, Stderr = &out, &out
		log.SetOutput(&out)
		err := RunWithContext(context.Background(), argsFor(slot, cmd))
		log.Print("log: tailscale up")
		errf("stderr: tailscale up\n")
		return out.String(), err
	}
	for _, slot := range []string{"0", "3"} {
		up, set := "tailscale up", "tailscale set"
		if slot != "0" {
			up, set = "tailscale --slot=3 up", "tailscale --slot=3 set"
		}
		out, err := run(slot, "status")
		if !strings.Contains(out, "run '"+up+"' to log in") {
			t.Errorf("slot %s: status printed %q, %v; want %q", slot, out, err, up)
		}
		for _, want := range []string{"log: " + up, "stderr: " + up} {
			if !strings.Contains(out, want) {
				t.Errorf("slot %s: printed %q; want %q", slot, out, want)
			}
		}
		_, err = run(slot, "metrics")
		if err == nil || !strings.Contains(err.Error(), "run '"+set+"' first") {
			t.Errorf("slot %s: metrics returned %v; want %q", slot, err, set)
		}
	}
}

// TestSlotConnectError checks that a message about a slot without a tailscaled
// says nothing about slot 0's.
func TestSlotConnectError(t *testing.T) {
	restoreAfterSlot(t)
	_, dialErr := net.Dial("unix", filepath.Join(t.TempDir(), "none"))
	clientErr := func() error {
		// As in client/local.
		return fmt.Errorf("Failed to connect to local Tailscale daemon for /localapi/v0/status; systemd tailscaled.service not running. Error: %w", dialErr)
	}

	err := clientErr()
	nameSlotInError(&err)
	if err.Error() != clientErr().Error() {
		t.Errorf("for slot 0: %q; want it unchanged", err)
	}

	nameSlotInOutput(newRootCmd(), 3)
	for _, err := range []error{clientErr(), fixTailscaledConnectError(clientErr())} {
		nameSlotInError(&err)
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "sudo systemctl start tailscaled@3\n") || strings.Contains(err.Error(), "tailscaled.service") {
			t.Errorf("for slot 3: %q", err)
		}
	}

	err = fmt.Errorf("run 'tailscale up': %w", fs.ErrExist)
	nameSlotInError(&err)
	if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), "'tailscale --slot=3 up'") {
		t.Errorf("another error for slot 3: %q", err)
	}
}

// TestSlotRefuses checks which commands an extra slot refuses, and that slot 0
// and other commands still reach tailscaled.
func TestSlotRefuses(t *testing.T) {
	var asked atomic.Bool
	argsFor := fakeTailscaled(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Store(true)
		http.Error(w, "test tailscaled", http.StatusInternalServerError)
	})

	const leaveOut = "leave out --slot"
	for _, tt := range []struct {
		args    string
		wantErr string // for slot 1, or empty if it's allowed
	}{
		{"exit-node", leaveOut},
		{"exit-node list", leaveOut},
		{"exit-node list --filter=x", leaveOut},
		{"exit-node suggest", leaveOut},
		{"update --yes --dry-run", leaveOut},

		{"up --exit-node=100.64.0.1", leaveOut},
		{"up --exit-node=auto:any", leaveOut},
		{"up --exit-node-allow-lan-access", leaveOut},
		{"up --advertise-routes=10.0.0.0/8", leaveOut},
		{"up --advertise-exit-node", leaveOut},
		{"up --advertise-connector", leaveOut},
		{"up --accept-routes --advertise-connector=true", leaveOut},
		{"login --exit-node=100.64.0.1", leaveOut},
		{"login --advertise-routes=10.0.0.0/8", leaveOut},
		{"set --exit-node=100.64.0.1", leaveOut},
		{"set --exit-node-allow-lan-access", leaveOut},
		{"set --advertise-routes=10.0.0.0/8", leaveOut},
		{"set --advertise-exit-node", leaveOut},
		{"set --advertise-connector", leaveOut},
		{"set --webclient", leaveOut},

		{"up", ""},
		{"up --accept-routes", ""},
		{"login", ""},
		{"set --accept-routes", ""},
		{"set --exit-node=", ""},
		{"set --exit-node-allow-lan-access=false", ""},
		{"set --advertise-routes=", ""},
		{"set --advertise-exit-node=false", ""},
		{"set --advertise-connector=false", ""},
		{"set --webclient=false", ""},
		{"status", ""},
	} {
		for _, slot := range []string{"0", "1"} {
			if cmd, _, _ := strings.Cut(tt.args, " "); slot == "0" && (tt.args == "exit-node" || cmd == "update") {
				continue // exits, or doesn't ask tailscaled
			}
			restoreAfterSlot(t)
			freshCommands()
			asked.Store(false)
			err := RunWithContext(context.Background(), argsFor(slot, tt.args))
			if slot == "1" && tt.wantErr != "" {
				if asked.Load() || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("slot 1: %q: %v, asked tailscaled: %v; want an error with %q before that", tt.args, err, asked.Load(), tt.wantErr)
				}
			} else if !asked.Load() {
				t.Errorf("slot %s: %q: %v; want it to ask tailscaled", slot, tt.args, err)
			}
		}
	}
}

// freshCommands undoes the parsing of earlier commands, which is kept in global
// variables.
func freshCommands() {
	walkCommands(newRootCmd(), func(w cmdWalk) bool {
		if c := w.Command; len(w.parents) > 0 {
			if c.FlagSet != nil {
				c.FlagSet.VisitAll(func(f *flag.Flag) { f.Value.Set(f.DefValue) })
			}
			*c = ffcli.Command{
				Name:        c.Name,
				ShortUsage:  c.ShortUsage,
				ShortHelp:   c.ShortHelp,
				LongHelp:    c.LongHelp,
				UsageFunc:   c.UsageFunc,
				FlagSet:     c.FlagSet,
				Options:     c.Options,
				Subcommands: c.Subcommands,
				Exec:        c.Exec,
			}
		}
		return true
	})
}
