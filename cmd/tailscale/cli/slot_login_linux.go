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
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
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

// slotLogin is the login command on a Linux host. It gives each tailnet a slot of
// its own, where upstream's makes slot 0 leave the tailnet that it is in.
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
	c.ShortHelp = "Log in to a tailnet, beside those that this machine is in"
	c.LongHelp = strings.TrimSpace(`
"tailscale login" logs this machine in to a Tailscale network, and keeps it in
those that it is in already. Each one has a slot, and this command uses the
lowest slot without a login. Slot 0 is the main tailnet. To log in again to a
tailnet that already has a slot, use "tailscale up" for that slot.

"tailscale login --slot=N" logs in to that slot, if nothing is there yet. With
--slot=0, it adds an account to the main slot and switches to it. "tailscale
switch" switches back.
`)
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
	if sl.socketGiven() {
		return sl.stock.Exec(ctx, args)
	}
	if sl.given && sl.slot == 0 {
		return sl.loginSlot0(ctx)
	}

	slots := readSlots(ctx)
	if sl.given {
		info := slots[sl.slot]
		used, err := info.used()
		if err != nil {
			return sl.cantTell(info.slot, err)
		}
		if used {
			return info.inUseError()
		}
		return sl.loginExtraSlot(ctx, info)
	}

	if !slots[0].running {
		return slot0Down(ctx)
	}
	for i, info := range slots {
		used, err := info.used()
		if err != nil {
			return sl.cantTell(info.slot, err)
		}
		if used {
			continue
		}
		if i == 0 {
			return sl.loginSlot0(ctx)
		}
		if err := refuseFlagsInSlot(sl.stock.FlagSet, fmt.Sprintf("this login is for slot %d, because the main tailnet has one", i)); err != nil {
			return err
		}
		errf("Logging in to another tailnet, in slot %d. To log in again to one of these instead, press Ctrl-C and use its command:\n", i)
		for _, info := range slots[:i] {
			again := info.command("up --force-reauth")
			if !info.current {
				again = info.switchCommand(info.logins[0])
			}
			errf("  Slot %d, %s: %s\n", info.slot, info.describe(), again)
		}
		useSlot(sl.root, info.slot)
		return sl.loginExtraSlot(ctx, info)
	}
	return fmt.Errorf("all %d slots have a login; 'tailscale logout --slot=N' frees one", len(slots))
}

// slot0Down returns the error for a tailscaled of slot 0 that didn't answer. The
// stock command would return about the same. But it isn't safe to run that,
// because what it does first is to leave the tailnet, and tailscaled may answer by
// now. Only tailscaled can tell whether slot 0 has a login: its state may not be
// where this command looks, or this user may not be able to read it.
func slot0Down(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := localClient.StatusWithoutPeers(ctx); err != nil {
		return err
	}
	return errors.New("the main tailnet's tailscaled didn't answer at first, but now it does; try again")
}

// cantTell returns the error for a slot that may have a login.
func (sl *slotLogin) cantTell(slot tsaddr.Slot, err error) error {
	return sl.suggestRoot(fmt.Errorf("can't tell whether slot %d has a login: %w", slot, err))
}

// suggestRoot adds to err that root can do what the command tried. For errors
// from tailscaled, RunWithContext does that.
func (sl *slotLogin) suggestRoot(err error) error {
	if os.Geteuid() == 0 || local.IsAccessDeniedError(err) {
		return err
	}
	return fmt.Errorf("%w\n\nUse 'sudo tailscale %s'", err, strings.Join(redactSecretArgs(sl.args), " "))
}

// redactSecretArgs returns args without the values of secret flags, which nothing
// should print. Later versions of Tailscale have a function of that name in cli.go.
func redactSecretArgs(args []string) []string {
	out := slices.Clone(args)
	for i := 0; i < len(out); i++ {
		name, val, hasVal := strings.Cut(out[i], "=")
		switch strings.TrimLeft(name, "-") {
		case "auth-key", "client-secret", "id-token":
		default:
			continue
		}
		if !hasVal && i+1 < len(out) {
			i++
			out[i] = "REDACTED"
		} else if hasVal && !strings.HasPrefix(val, "file:") {
			out[i] = name + "=REDACTED"
		}
	}
	return out
}

// loginSlot0 is the stock command. If it wasn't --slot that chose slot 0, that had
// no login before.
func (sl *slotLogin) loginSlot0(ctx context.Context) error {
	loginErr := sl.stock.Exec(ctx, nil)
	if !sl.given {
		// Even after an error, it may have a login, as in loginExtraSlot.
		_, err := logoutIfElsewhere(ctx, readSlots(ctx), 0)
		return cmp.Or(err, loginErr)
	}
	if loginErr != nil {
		return loginErr
	}
	if other, _ := findTailnet(readSlots(ctx), 0); other != nil {
		errf("Slot %d is in this tailnet too. To make slot %d leave it, run '%s'.\n", other.slot, other.slot, other.command("logout"))
	}
	return nil
}

// loginExtraSlot logs in to a slot that has no login, and that localClient is
// for. It leaves the slot as it was if that fails.
//
// Two logins at the same time can take the same slot. And if this command is killed
// with SIGKILL, the slot's service goes on running without a login. The next login
// then uses that slot.
func (sl *slotLogin) loginExtraSlot(ctx context.Context, info slotInfo) error {
	ctx, stopNotify := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stopNotify()
	cleanupCtx := context.WithoutCancel(ctx)
	slot := info.slot
	unit := slotUnit(slot)

	started, loggingIn := false, false
	undo := sync.OnceFunc(func() {
		if started {
			if _, err := systemctl(cleanupCtx, "stop", unit); err != nil {
				errf("%v\n", err)
			}
		} else if loggingIn {
			// Otherwise, the login link would still work.
			localClient.SwitchToEmptyProfile(cleanupCtx)
		}
	})
	interrupted := func(err error) error {
		if ctx.Err() != nil {
			return fmt.Errorf("interrupted; slot %d has no login", slot)
		}
		return err
	}

	if !info.running {
		state, err := systemctl(ctx, "show", "--property=ActiveState", "--value", unit)
		if err == nil {
			started = state == "inactive" || state == "failed"
			_, err = systemctl(ctx, "start", unit)
		}
		if err != nil {
			if started {
				systemctl(cleanupCtx, "stop", unit) // or systemd keeps trying
			}
			return interrupted(sl.suggestRoot(fmt.Errorf("slot %d needs a tailscaled of its own: %w", slot, err)))
		}
		if info, err = awaitSlot(ctx, slot); err != nil {
			undo()
			return interrupted(err)
		}
		// Its state may not be where this command has looked.
		used, err := info.used()
		if err != nil {
			undo()
			return sl.cantTell(slot, err)
		}
		if used {
			undo()
			return info.inUseError()
		}
	}

	// The stock command ends the process on some errors.
	exit := Fatalf
	defer func() { Fatalf = exit }()
	Fatalf = func(format string, a ...any) {
		Fatalf = exit
		undo()
		fatalf(format, a...)
	}
	loggingIn = true
	loginErr := sl.stock.Exec(ctx, nil)
	Fatalf = exit

	slots := readSlots(cleanupCtx)
	if loginErr != nil && len(slots[slot].logins) == 0 {
		undo()
		return interrupted(loginErr)
	}
	// It may have a login even after an error, for example while an admin of the
	// tailnet has yet to approve this machine.
	if done, err := logoutIfElsewhere(cleanupCtx, slots, slot); err != nil {
		if done {
			undo()
		}
		return err
	}
	if loginErr != nil {
		return fmt.Errorf("slot %d has a login, but isn't connected yet: %w", slot, loginErr)
	}
	if out, err := systemctl(ctx, "show", "--property=WantedBy", "--property=RequiredBy", "--value", unit); err == nil && out == "" {
		errf("Slot %d doesn't start at boot. To change that, run 'sudo systemctl enable tailscaled@%d', or on NixOS, change the configuration.\n", slot, slot)
	}
	return nil
}

// logoutIfElsewhere undoes the login of a slot, which localClient is for, if
// another slot is in the same tailnet. Then it returns an error, and whether it
// could undo it.
func logoutIfElsewhere(ctx context.Context, slots []slotInfo, slot tsaddr.Slot) (done bool, _ error) {
	info := slots[slot]
	other, unknown := findTailnet(slots, slot)
	if other == nil {
		for _, u := range unknown {
			errf("Can't tell whether slot %d is in the same tailnet: %v\n", u.slot, u.err)
		}
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := localClient.Logout(ctx); err != nil {
		return false, fmt.Errorf("slot %d is in %s already, but undoing this login failed: %w\nTry '%s'", other.slot, info.tailnet(), err, info.command("logout"))
	}
	return true, fmt.Errorf("slot %d is in %s already, so this login was undone", other.slot, info.tailnet())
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
	next := -1
	for i, info := range slots {
		used, err := info.used()
		if next < 0 && err != nil {
			next = len(slots) // unknown
		} else if next < 0 && !used {
			next = i
		}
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
	if next < len(slots) && !sl.given && slots[0].running {
		errf("\n'tailscale login' would use slot %d.\n", next)
	}
	return nil
}

const slotNotRunning = "service not running"

// slotInfo is what is known about a slot.
type slotInfo struct {
	slot    tsaddr.Slot
	running bool               // whether its tailscaled answers
	state   string             // of the connection; empty if it isn't running
	expired bool               // whether the user has to log in again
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

func (info slotInfo) describe() string {
	state := cmp.Or(info.state, slotNotRunning)
	if !info.current {
		state = "not in use"
	}
	return fmt.Sprintf("%s (%s, %s)", info.tailnet(), accountName(info.logins[0]), state)
}

// command returns the command line that runs a subcommand for the slot.
func (info slotInfo) command(sub string) string {
	if info.slot == 0 {
		return "tailscale " + sub
	}
	return fmt.Sprintf("tailscale --slot=%d %s", info.slot, sub)
}

func (info slotInfo) inUseError() error {
	if !info.current {
		return fmt.Errorf("slot %d has a login already: %s\nTo use that, run '%s'. To use the slot for another tailnet, run '%s' after that", info.slot, info.describe(), info.switchCommand(info.logins[0]), info.command("logout"))
	}
	up := info.command("up")
	if info.expired {
		up += " --force-reauth"
	}
	return fmt.Errorf("slot %d has a login already: %s\nTo connect it, use '%s'. To use the slot for another tailnet, first use '%s'", info.slot, info.describe(), up, info.command("logout"))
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
	info.state, info.expired = connectionState(st)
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
// has a login, and whether it needs a new one.
func connectionState(st *ipnstate.Status) (state string, expired bool) {
	switch st.BackendState {
	case ipn.Running.String():
		return "connected", false
	case ipn.Stopped.String():
		return "stopped", false
	case ipn.NeedsLogin.String():
		if self := st.Self; self != nil && self.KeyExpiry != nil && self.KeyExpiry.Before(time.Now()) {
			return "key expired", true
		}
		return "needs login", true
	case ipn.NeedsMachineAuth.String():
		return "needs approval", false
	}
	return "connecting", false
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

var slotStartTimeout = 10 * time.Second // except in tests

// awaitSlot waits until the tailscaled of a slot answers.
func awaitSlot(ctx context.Context, slot tsaddr.Slot) (slotInfo, error) {
	for start := time.Now(); time.Since(start) < slotStartTimeout; time.Sleep(100 * time.Millisecond) {
		if info := readSlot(ctx, slot); info.running || ctx.Err() != nil {
			return info, ctx.Err()
		}
	}
	return slotInfo{}, fmt.Errorf("the tailscaled of slot %d has started, but doesn't answer at %s", slot, slotSocket(int(slot)))
}

// findTailnet returns another slot in the tailnet that the given one is in, or
// nil. It also returns the slots that it can't tell this about.
func findTailnet(slots []slotInfo, slot tsaddr.Slot) (same *slotInfo, unknown []slotInfo) {
	if len(slots[slot].logins) == 0 {
		return nil, nil
	}
	own := tailnetID(slots[slot].logins[0])
	for i, info := range slots {
		if info.slot == slot {
			continue
		}
		for _, p := range info.logins {
			if info.err != nil {
				break
			}
			switch id := tailnetID(p); {
			case id.server != own.server:
			case id.name == "" || own.name == "":
				info.err = errors.New("tailscaled doesn't know the names of both yet")
			case id == own && same == nil:
				same = &slots[i]
			}
		}
		if info.err != nil {
			unknown = append(unknown, info)
		}
	}
	return same, unknown
}

// tailnetID identifies the tailnet of a login. Saved logins don't have the ID that
// the control server uses. But each tailnet of a server has a DNS suffix of its own.
// The name is empty in logins from before tailscaled saved it. A new login doesn't show
// up before it has one.
func tailnetID(p ipn.LoginProfile) (id struct{ server, name string }) {
	id.server = strings.TrimSuffix(p.ControlURL, "/")
	if id.server == "" || ipn.IsLoginServerSynonym(id.server) {
		id.server = ipn.DefaultControlURL
	}
	id.name = cmp.Or(p.NetworkProfile.MagicDNSName, p.NetworkProfile.DomainName)
	return id
}

func slotUnit(slot tsaddr.Slot) string { return fmt.Sprintf("tailscaled@%d.service", slot) }

// systemctl runs a systemctl command, which never asks for a password.
func systemctl(ctx context.Context, args ...string) (output string, _ error) {
	out, err := exec.CommandContext(ctx, "systemctl", append([]string{"--no-ask-password"}, args...)...).CombinedOutput()
	output = strings.TrimSpace(string(out))
	if err != nil {
		err = fmt.Errorf("'systemctl %s' failed: %w", strings.Join(args, " "), err)
		if output != "" {
			err = fmt.Errorf("%w\n%s", err, output)
		}
	}
	return output, err
}
