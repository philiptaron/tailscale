// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
)

// slotStateFile returns the path of the file in which the tailscaled of a slot
// has its logins, except in tests.
var slotStateFile = func(slot int) string {
	dir := paths.SlotStateDir(slot)
	if slot == 0 {
		// The above depends on what this user can write to.
		dir = "/var/lib/tailscale"
	}
	return filepath.Join(dir, "tailscaled.state")
}

// slotLogin is the login command on a Linux host.
type slotLogin struct {
	root  *ffcli.Command
	stock *ffcli.Command // upstream's
	args  []string       // of the whole command line, for messages
	slot  tsaddr.Slot
	given bool // whether --slot chose the slot
}

// addSlotLogin puts a slotLogin in the place of root's login command.
func addSlotLogin(root *ffcli.Command, args []string) *slotLogin {
	sl := &slotLogin{root: root, args: args}
	i := slices.Index(root.Subcommands, loginCmd)
	sl.stock = root.Subcommands[i]
	c := *sl.stock
	c.ShortUsage = "tailscale login [flags]\ntailscale login status"
	c.Exec = sl.login
	c.Subcommands = []*ffcli.Command{{
		Name:       "status",
		ShortUsage: "tailscale login status",
		ShortHelp:  "List the tailnets that this machine is logged in to",
		FlagSet:    newFlagSet("status"),
		UsageFunc:  usageFunc,
		Exec:       sl.status,
	}}
	root.Subcommands[i] = &c
	return sl
}

// socketGiven reports whether the command is for the tailscaled at a given
// socket, whatever slot that has.
func (sl *slotLogin) socketGiven() (given bool) {
	sl.root.FlagSet.Visit(func(f *flag.Flag) { given = given || f.Name == "socket" })
	return given
}

func (sl *slotLogin) login(ctx context.Context, args []string) error {
	if len(args) > 0 {
		// The stock command says so only after it has left the tailnet.
		return fmt.Errorf("tailscale login: unknown subcommand: %s", args[0])
	}
	return sl.stock.Exec(ctx, args)
}

func (sl *slotLogin) status(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("tailscale login status: unknown word: %s", args[0])
	}
	if sl.socketGiven() {
		return errors.New("login status is about all slots; leave out --socket")
	}
	slots := readSlots(ctx)
	w := tabwriter.NewWriter(Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "SLOT\tTAILNET\tACCOUNT\tSTATE\n")
	var notes []string
	for i, info := range slots {
		used, err := info.used()
		if sl.given && info.slot != sl.slot {
			continue
		}
		if info.err != nil && (i == 0 || !used || info.tailnet() == "?") {
			// The rest of what is missing about an extra slot isn't shown.
			notes = append(notes, fmt.Sprintf("Can't read everything about slot %d: %v", i, info.err))
		}
		switch {
		case err != nil:
			fmt.Fprintf(w, "%d\t?\t?\t%s\n", i, cmp.Or(info.state, slotNotRunning))
		case used:
			for j, p := range info.logins {
				state := cmp.Or(info.state, slotNotRunning)
				if j > 0 || !info.current {
					state = "not in use"
					if i == 0 || !info.current {
						state += fmt.Sprintf("; to use it, run '%s'", info.switchCommand(p))
					}
				}
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", i, tailnetName(p), accountName(p), state)
			}
		case info.running || i == 0 || sl.given:
			fmt.Fprintf(w, "%d\t-\t-\tno login\n", i)
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(notes) > 0 {
		errf("\n%s\n", strings.Join(notes, "\n"))
		if os.Geteuid() != 0 {
			errf("Use 'sudo tailscale %s' to see more.\n", strings.Join(sl.args, " "))
		}
	}
	return nil
}

const slotNotRunning = "service not running"

// slotInfo is what is known about a slot.
type slotInfo struct {
	slot    tsaddr.Slot
	running bool               // whether its tailscaled answers
	state   string             // of the connection; empty if it isn't running
	logins  []ipn.LoginProfile // that are saved; the one in use is the first
	current bool               // whether one is in use
	err     error              // if anything above may be missing
}

// used reports whether the slot has a saved login.
func (info slotInfo) used() (bool, error) {
	if len(info.logins) > 0 {
		return true, nil
	}
	return false, info.err
}

func (info slotInfo) tailnet() string {
	if len(info.logins) == 0 {
		return "a tailnet"
	}
	return tailnetName(info.logins[0])
}

// command returns the command line that runs a subcommand for the slot.
func (info slotInfo) command(sub string) string {
	if info.slot == 0 {
		return "tailscale " + sub
	}
	return fmt.Sprintf("tailscale --slot=%d %s", info.slot, sub)
}

// switchCommand returns the command line that makes the slot use a saved login.
func (info slotInfo) switchCommand(p ipn.LoginProfile) string {
	return info.command("switch " + string(p.ID))
}

func tailnetName(p ipn.LoginProfile) string {
	return cmp.Or(p.NetworkProfile.MagicDNSName, p.NetworkProfile.DisplayNameOrDefault(), "?")
}

func accountName(p ipn.LoginProfile) string {
	return cmp.Or(p.UserProfile.LoginName, p.Name, "?")
}

// readSlots returns what is known about each slot, in order.
func readSlots(ctx context.Context) []slotInfo {
	ret := make([]slotInfo, tsaddr.MaxSlot+1)
	var wg sync.WaitGroup
	for i := range ret {
		wg.Go(func() { ret[i] = readSlot(ctx, tsaddr.Slot(i)) })
	}
	wg.Wait()
	return ret
}

func readSlot(ctx context.Context, slot tsaddr.Slot) slotInfo {
	info := slotInfo{slot: slot}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second) // in case it hangs
	defer cancel()
	lc := &local.Client{Socket: slotSocket(int(slot)), UseSocketOnly: true}
	c, err := new(net.Dialer).DialContext(ctx, "unix", lc.Socket)
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, fs.ErrPermission) {
			path := slotStateFile(int(slot))
			info.logins, info.current, err = readSavedLogins(path)
			if slot == 0 && err == nil && len(info.logins) == 0 {
				// Slot 0 must not look free because of that.
				err = fmt.Errorf("its service isn't running, and there is no login in %s, but it may have its state elsewhere", path)
			}
		}
		info.err = err
		return info
	}
	c.Close()
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		info.err = err
		return info
	}
	info.running = true
	info.state = connectionState(st)
	current, all, err := lc.ProfileStatus(ctx)
	if err != nil {
		// Without the right to change tailscaled, one sees only the login that
		// is in use.
		info.err = err
		if st.HaveNodeKey {
			info.logins, info.current = []ipn.LoginProfile{loginFromStatus(st)}, true
		}
		return info
	}
	info.logins, info.current = currentFirst(all, current.Key)
	return info
}

// connectionState returns what a user would call the state of a tailscaled that
// has a login.
func connectionState(st *ipnstate.Status) string {
	switch st.BackendState {
	case ipn.Running.String():
		return "connected"
	case ipn.Stopped.String():
		return "stopped"
	case ipn.NeedsLogin.String():
		if self := st.Self; self != nil && self.KeyExpiry != nil && self.KeyExpiry.Before(time.Now()) {
			return "key expired"
		}
		return "needs login"
	case ipn.NeedsMachineAuth.String():
		return "needs approval"
	}
	return "connecting"
}

// loginFromStatus returns the parts of a login that status has.
func loginFromStatus(st *ipnstate.Status) (p ipn.LoginProfile) {
	if tn := st.CurrentTailnet; tn != nil {
		p.NetworkProfile = ipn.NetworkProfile{MagicDNSName: tn.MagicDNSSuffix, DomainName: tn.Name}
	}
	if st.Self != nil {
		p.UserProfile = st.User[st.Self.UserID]
	}
	return p
}

// readSavedLogins returns the logins in the state file of a tailscaled that isn't
// running.
func readSavedLogins(path string) (_ []ipn.LoginProfile, current bool, _ error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(b) == 0 {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var state map[ipn.StateKey][]byte
	if err := json.Unmarshal(b, &state); err != nil {
		return nil, false, fmt.Errorf("its service isn't running, and %s is encrypted or damaged", path)
	}
	var logins map[ipn.ProfileID]ipn.LoginProfile
	if b := state[ipn.KnownProfilesStateKey]; len(b) > 0 {
		if err := json.Unmarshal(b, &logins); err != nil {
			return nil, false, fmt.Errorf("the logins in %s: %w", path, err)
		}
	}
	all := make([]ipn.LoginProfile, 0, len(logins))
	for _, p := range logins {
		all = append(all, p)
	}
	slices.SortFunc(all, func(a, b ipn.LoginProfile) int { return a.Created.Compare(b.Created) })
	all, current = currentFirst(all, ipn.StateKey(state[ipn.CurrentProfileStateKey]))
	return all, current, nil
}

// currentFirst moves the login with the given key to the front, and reports
// whether there is one.
func currentFirst(logins []ipn.LoginProfile, key ipn.StateKey) (_ []ipn.LoginProfile, found bool) {
	i := slices.IndexFunc(logins, func(p ipn.LoginProfile) bool { return p.Key == key })
	if i < 0 {
		return logins, false
	}
	p := logins[i]
	return slices.Insert(slices.Delete(logins, i, i+1), 0, p), true
}
