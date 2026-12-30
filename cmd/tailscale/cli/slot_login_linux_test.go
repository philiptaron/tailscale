// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
)

// fakeSlots stands in for the tailscaleds of a host, running and not.
type fakeSlots struct {
	t       *testing.T
	dir     string
	changes []string // requests that could have changed something
}

func newFakeSlots(t *testing.T) *fakeSlots {
	t.Helper()
	f := &fakeSlots{t: t, dir: t.TempDir()}
	path := func(slot int, name string) string { return filepath.Join(f.dir, fmt.Sprint(name, slot)) }
	tstest.Replace(t, &slotSocket, func(slot int) string { return path(slot, "sock") })
	tstest.Replace(t, &slotStateFile, func(slot int) string { return path(slot, "state") })
	t.Setenv("PATH", f.dir) // which has no systemctl
	return f
}

// running adds a slot whose tailscaled answers with status. If logins is nil, this
// user has no right to see them. The last one is in use, except with freeStatus.
func (f *fakeSlots) running(slot int, status string, logins []ipn.LoginProfile) {
	f.t.Helper()
	ln, err := net.Listen("unix", slotSocket(slot))
	if err != nil {
		f.t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != "GET":
			f.changes = append(f.changes, r.Method+" "+r.URL.Path)
			http.Error(w, "write access denied", http.StatusForbidden)
		case r.URL.Path == "/localapi/v0/status":
			fmt.Fprint(w, status)
		case logins == nil:
			http.Error(w, "profiles access denied", http.StatusForbidden)
		case r.URL.Path == "/localapi/v0/profiles/current":
			var current ipn.LoginProfile
			if len(logins) > 0 && status != freeStatus {
				current = logins[len(logins)-1]
			}
			json.NewEncoder(w).Encode(current)
		case r.URL.Path == "/localapi/v0/profiles/":
			json.NewEncoder(w).Encode(logins)
		}
	})}
	go srv.Serve(ln)
	f.t.Cleanup(func() { srv.Close() })
}

// saved adds a slot whose tailscaled doesn't run.
func (f *fakeSlots) saved(slot int, state string, mode os.FileMode) {
	f.t.Helper()
	if err := os.WriteFile(slotStateFile(slot), []byte(state), mode); err != nil {
		f.t.Fatal(err)
	}
}

// run runs a command, and returns what it prints and its error.
func (f *fakeSlots) run(args string) string {
	f.t.Helper()
	restoreAfterSlot(f.t)
	freshCommands(f.t)
	var out bytes.Buffer
	Stdout, Stderr = &out, &out
	localClient.Socket = slotSocket(0)
	f.changes = nil
	if err := RunWithContext(context.Background(), strings.Fields(args)); err != nil {
		fmt.Fprintf(&out, "error: %v\n", err)
	}
	return out.String()
}

func testLogin(id, tailnet, account, server string) ipn.LoginProfile {
	return ipn.LoginProfile{
		ID:             ipn.ProfileID(id),
		Key:            ipn.StateKey("profile-" + id),
		NetworkProfile: ipn.NetworkProfile{MagicDNSName: tailnet, DomainName: account},
		UserProfile:    tailcfg.UserProfile{LoginName: account},
		ControlURL:     server,
	}
}

// testState returns the content of a state file with these logins. The last one is
// in use.
func testState(t *testing.T, logins ...ipn.LoginProfile) string {
	t.Helper()
	profiles := map[ipn.ProfileID]ipn.LoginProfile{}
	state := map[ipn.StateKey][]byte{"_machinekey": []byte("x")}
	for _, p := range logins {
		profiles[p.ID] = p
		state[ipn.CurrentProfileStateKey] = []byte(p.Key)
	}
	var err error
	if state[ipn.KnownProfilesStateKey], err = json.Marshal(profiles); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	runningStatus = `{"BackendState":"Running","HaveNodeKey":true,"CurrentTailnet":{"Name":"example.com","MagicDNSSuffix":"main.ts.net"},"Self":{"UserID":1},"User":{"1":{"LoginName":"alice@example.com"}}}`
	// After a restart, a tailscaled that is down doesn't know this.
	stoppedStatus = `{"BackendState":"Stopped","HaveNodeKey":true}`
	freeStatus    = `{"BackendState":"NeedsLogin"}`
)

func TestLoginStatus(t *testing.T) {
	f := newFakeSlots(t)
	f.running(0, runningStatus, []ipn.LoginProfile{testLogin("a", "other.ts.net", "bob@example.com", ""), testLogin("b", "main.ts.net", "alice@example.com", "")})
	f.saved(1, testState(t, testLogin("c", "old.ts.net", "old@work.example", ""), testLogin("d", "work.ts.net", "alice@work.example", "")), 0600)
	f.running(2, freeStatus, []ipn.LoginProfile{})
	f.saved(4, testState(t), 0600)
	f.saved(5, "", 0600)
	f.saved(6, strings.Replace(testState(t, testLogin("e", "left.ts.net", "alice@left.example", "")), "_current-profile", "_x", 1), 0600)
	f.saved(7, `{"key":{"Private":"x"},"nonce":"","data":""}`, 0600)
	f.running(8, freeStatus, []ipn.LoginProfile{testLogin("f", "unused.ts.net", "bob@example.com", "")})
	want := `SLOT  TAILNET        ACCOUNT             STATE
0     main.ts.net    alice@example.com   connected
0     other.ts.net   bob@example.com     not in use; to use it, run 'tailscale switch a'
1     work.ts.net    alice@work.example  service not running
1     old.ts.net     old@work.example    not in use
2     -              -                   no login
6     left.ts.net    alice@left.example  not in use; to use it, run 'tailscale --slot=6 switch e'
7     ?              ?                   service not running
8     unused.ts.net  bob@example.com     not in use; to use it, run 'tailscale --slot=8 switch f'
`
	got := f.run("login status")
	if !strings.HasPrefix(got, want) || !strings.Contains(got, "about slot 7: its service isn't running, and "+slotStateFile(7)+" is encrypted or damaged") {
		t.Errorf("login status printed\n%s\nwant\n%s", got, want)
	}
}

// TestLoginStatusWithoutRights checks what someone who can't change tailscaled sees.
func TestLoginStatusWithoutRights(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read all files")
	}
	f := newFakeSlots(t)
	f.running(0, stoppedStatus, nil)
	f.running(1, runningStatus, nil)
	f.running(2, freeStatus, nil)
	f.saved(3, testState(t), 0)
	got := f.run("login status")
	for _, want := range []string{
		"0     ?            ?                  stopped\n",
		"1     main.ts.net  alice@example.com  connected\n",
		"2     ?            ?                  needs login\n",
		"3     ?            ?                  service not running\n",
		"about slot 0: ",
		"about slot 2: ",
		"about slot 3: open " + slotStateFile(3) + ": permission denied\n",
		"Use 'sudo tailscale login status' to see more.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("login status printed\n%s\nwant %q", got, want)
		}
	}
	if strings.Contains(got, "about slot 1") || len(f.changes) > 0 {
		t.Errorf("login status printed\n%s\nand did %q", got, f.changes)
	}
}

// TestLoginStatusSlot0Stopped checks that slot 0 never looks free when its tailscaled
// doesn't run, because a file can't tell.
func TestLoginStatusSlot0Stopped(t *testing.T) {
	path := slotStateFile(0)
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	if again := slotStateFile(0); path != "/var/lib/tailscale/tailscaled.state" || again != path {
		t.Errorf("slot 0's state is in %s or %s", path, again)
	}

	f := newFakeSlots(t)
	for _, tt := range []struct {
		name string
		file func()
		row  string
		note string
	}{
		{"no-file", func() {}, "?  ?  service not running", "there is no login in "},
		{"no-login", func() { f.saved(0, testState(t), 0600) }, "?  ?  service not running", "there is no login in "},
		{"login", func() { f.saved(0, testState(t, testLogin("a", "main.ts.net", "alice", "")), 0600) }, "main.ts.net  alice  service not running", ""},
		{"no-rights", func() {
			if err := os.Chmod(slotStateFile(0), 0); err != nil {
				t.Fatal(err)
			}
		}, "?  ?  service not running", "permission denied"},
	} {
		if tt.name == "no-rights" && os.Geteuid() == 0 {
			continue // root can read all files
		}
		tt.file()
		got := f.run("login status")
		row := regexp.MustCompile("(?m)^0 +" + strings.ReplaceAll(regexp.QuoteMeta(tt.row), "  ", " +") + "$")
		if !row.MatchString(got) || !strings.Contains(got, tt.note) || strings.Contains(got, "about slot 0") != (tt.note != "") || strings.Contains(got, "would use") {
			t.Errorf("%s: login status printed\n%s\nwant %q and %q", tt.name, got, tt.row, tt.note)
		}
	}
}

// TestSlotSwitch checks that an extra slot can start to use a saved login, but not
// change to another one.
func TestSlotSwitch(t *testing.T) {
	f := newFakeSlots(t)
	a, b := testLogin("a", "a.ts.net", "alice@example.com", ""), testLogin("b", "b.ts.net", "bob@example.com", "")
	f.running(1, runningStatus, []ipn.LoginProfile{a, b})
	f.running(2, freeStatus, []ipn.LoginProfile{a, b})
	for _, args := range []string{"switch", "switch a", "switch --list", "switch remove a"} {
		if got := f.run("--slot=1 " + args); !strings.Contains(got, "'tailscale --slot=1 logout' and then 'tailscale --slot=1 login'") || len(f.changes) > 0 {
			t.Errorf("%s: printed\n%s\nand did %q", args, got, f.changes)
		}
	}
	if got := f.run("--slot=2 switch --list"); !strings.Contains(got, "alice@example.com") || strings.Contains(got, "error") {
		t.Errorf("with no login in use, switch --list printed\n%s", got)
	}
}

// TestLoginUnknownWord checks that a mistyped "login status" changes nothing.
func TestLoginUnknownWord(t *testing.T) {
	f := newFakeSlots(t)
	f.running(0, runningStatus, []ipn.LoginProfile{testLogin("a", "main.ts.net", "alice@example.com", "")})
	for _, args := range []string{"login stauts", "login --slot=0 stauts", "login --accept-routes stauts", "login status now"} {
		if got := f.run(args); !strings.Contains(got, "error: tailscale login") || len(f.changes) > 0 {
			t.Errorf("%s printed\n%s\nand did %q", args, got, f.changes)
		}
	}
}

// TestLoginWithoutRights checks that login changes nothing if it can't tell what a
// slot has, or can't start its service.
func TestLoginWithoutRights(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read all files")
	}
	for _, tt := range []struct {
		name  string
		slots func(*fakeSlots)
		want  []string
	}{
		{
			"slot-0-hidden",
			func(f *fakeSlots) { f.running(0, freeStatus, nil) },
			[]string{"can't tell whether slot 0 has a login: ", "Use 'sudo tailscale login'."},
		},
		{
			"slot-1-hidden",
			func(f *fakeSlots) {
				f.running(0, runningStatus, nil)
				f.saved(1, testState(f.t), 0)
			},
			[]string{"can't tell whether slot 1 has a login: ", "permission denied", "Use 'sudo tailscale login'"},
		},
		{
			"slot-2-hidden",
			func(f *fakeSlots) {
				f.running(0, stoppedStatus, nil)
				f.running(1, runningStatus, nil)
				f.running(2, freeStatus, nil)
			},
			[]string{"can't tell whether slot 2 has a login: ", "Use 'sudo tailscale login'."},
		},
		{
			"no-systemctl",
			func(f *fakeSlots) { f.running(0, runningStatus, nil) },
			[]string{"slot 1 needs a tailscaled of its own: ", "Use 'sudo tailscale --slot=1 login'"},
		},
		{
			"slot-1-not-in-use",
			func(f *fakeSlots) {
				f.running(0, runningStatus, nil)
				f.running(1, freeStatus, []ipn.LoginProfile{testLogin("a", "work.ts.net", "alice", "")})
			},
			[]string{"  Slot 1, work.ts.net (alice, not in use): tailscale --slot=1 switch a\n"},
		},
		{
			"slot-0-down",
			func(f *fakeSlots) {},
			[]string{"Failed to connect to local Tailscale daemon"},
		},
		{
			"slot-0-down-with-login",
			func(f *fakeSlots) { f.saved(0, testState(f.t, testLogin("a", "main.ts.net", "alice", "")), 0600) },
			[]string{"Failed to connect to local Tailscale daemon"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeSlots(t)
			tt.slots(f)
			got := f.run("login")
			for _, want := range append(tt.want, "error: ") {
				if !strings.Contains(got, want) {
					t.Errorf("login printed\n%s\nwant %q", got, want)
				}
			}
			if len(f.changes) > 0 {
				t.Errorf("login did %q", f.changes)
			}
			// This would make slot 0 leave its tailnet.
			if strings.Contains(got, "login --slot=0") {
				t.Errorf("login printed\n%s\nwant nothing about --slot=0", got)
			}
		})
	}
}

// TestLoginHidesSecrets checks that login doesn't print the values of secret flags
// when it suggests to run the same command as root.
func TestLoginHidesSecrets(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root gets no such suggestion")
	}
	for _, tt := range []struct{ args, want string }{
		{"--auth-key=abc123 --hostname=foo", "--auth-key=REDACTED --hostname=foo"},
		{"--auth-key abc123 --hostname=foo", "--auth-key REDACTED --hostname=foo"},
		{"--client-secret=abc123 --id-token=abc123", "--client-secret=REDACTED --id-token=REDACTED"},
		{"--auth-key=file:/run/key", "--auth-key=file:/run/key"},
	} {
		f := newFakeSlots(t)
		f.running(0, runningStatus, nil)
		f.saved(1, testState(t), 0) // which this user can't read
		got := f.run("login " + tt.args)
		if want := "Use 'sudo tailscale login " + tt.want + "'"; !strings.Contains(got, want) || strings.Contains(got, "abc123") {
			t.Errorf("login %s printed\n%s\nwant %s", tt.args, got, want)
		}
	}
}

// TestLoginLeavesServiceRunning checks that login doesn't stop a service that it
// hasn't started, even if that doesn't work.
func TestLoginLeavesServiceRunning(t *testing.T) {
	f := newFakeSlots(t)
	f.running(0, runningStatus, nil)
	tstest.Replace(t, &slotStartTimeout, 10*time.Millisecond)
	for _, tt := range []struct{ state, want string }{
		{"active", "show start"},
		{"activating", "show start"},
		{"inactive", "show start stop"},
		{"failed", "show start stop"},
	} {
		calls := filepath.Join(f.dir, "calls")
		script := fmt.Sprintf("#!/bin/sh\necho $2 >>%s\n[ $2 != show ] || echo %s\n", calls, tt.state)
		if err := os.WriteFile(filepath.Join(f.dir, "systemctl"), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		out := f.run("login")
		b, err := os.ReadFile(calls)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(strings.Fields(string(b)), " "); got != tt.want || !strings.Contains(out, "the tailscaled of slot 1 has started, but doesn't answer") {
			t.Errorf("%s: login printed\n%s\nand did %q; want %q", tt.state, out, got, tt.want)
		}
		os.Remove(calls)
	}
}

func TestLoginAllSlotsUsed(t *testing.T) {
	f := newFakeSlots(t)
	f.running(0, runningStatus, nil)
	for slot := 1; slot < 64; slot++ {
		f.saved(slot, testState(t, testLogin("a", fmt.Sprintf("t%d.ts.net", slot), "alice@example.com", "")), 0600)
	}
	if got := f.run("login"); !strings.Contains(got, "all 64 slots have a login") {
		t.Errorf("login printed\n%s", got)
	}
	os.Remove(slotStateFile(63))
	if got := f.run("login"); !strings.Contains(got, "in slot 63.") || !strings.Contains(got, "Slot 62, t62.ts.net (") {
		t.Errorf("login printed\n%s\nwant it to use slot 63", got)
	}
}

func TestFindTailnet(t *testing.T) {
	const headscale = "https://headscale.example"
	for _, tt := range []struct {
		name string
		a, b ipn.LoginProfile
		same any // or unknown
	}{
		{"same", testLogin("a", "x.ts.net", "alice@example.com", ""), testLogin("b", "x.ts.net", "alice@example.com", ""), true},
		{"other-account", testLogin("a", "x.ts.net", "alice@example.com", ""), testLogin("b", "x.ts.net", "bob@example.com", ""), true},
		{"other-tailnet", testLogin("a", "x.ts.net", "alice@example.com", ""), testLogin("b", "y.ts.net", "alice@example.com", ""), false},
		{"other-server", testLogin("a", "x.ts.net", "alice@example.com", ""), testLogin("b", "x.ts.net", "alice@example.com", headscale), false},
		{"server-synonym", testLogin("a", "x.ts.net", "a", "https://login.tailscale.com"), testLogin("b", "x.ts.net", "a", ipn.DefaultControlURL), true},
		{"server-spelling", testLogin("a", "x", "a", headscale), testLogin("b", "x", "a", headscale+"/"), true},
		{"without-suffix", testLogin("a", "", "example.com", headscale), testLogin("b", "", "example.com", headscale), true},
		{"no-names", testLogin("a", "", "", ""), testLogin("b", "", "", ""), "unknown"},
		{"no-name-in-other-slot", testLogin("a", "", "", ""), testLogin("b", "x.ts.net", "a", ""), "unknown"},
		{"no-name-yet", testLogin("a", "x.ts.net", "a", ""), testLogin("b", "", "", ""), "unknown"},
		{"no-names-other-server", testLogin("a", "", "", ""), testLogin("b", "", "", headscale), false},
	} {
		slots := []slotInfo{{slot: 0}, {slot: 1, logins: []ipn.LoginProfile{testLogin("z", "z.ts.net", "z", ""), tt.a}}, {slot: 2, logins: []ipn.LoginProfile{tt.b}}}
		other, unknown := findTailnet(slots, 2)
		var same any = other != nil && other.slot == 1
		if other == nil && len(unknown) == 1 && unknown[0].slot == 1 && unknown[0].err != nil {
			same = "unknown"
		}
		if same != tt.same || other != nil && len(unknown) > 0 {
			t.Errorf("%s: found %+v, unknown: %+v; want slot 1: %v", tt.name, other, unknown, tt.same)
		}
	}

	slots := []slotInfo{{slot: 0, err: os.ErrPermission}, {slot: 1, logins: []ipn.LoginProfile{testLogin("a", "x", "x", "")}}}
	if other, unknown := findTailnet(slots, 1); other != nil || len(unknown) != 1 {
		t.Errorf("found %v, %v; want slot 0 to be unknown", other, unknown)
	}
}
