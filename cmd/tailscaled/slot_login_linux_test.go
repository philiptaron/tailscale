// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

const testSystemdSocket = "/run/test-systemd.sock"

// The test program is also the systemctl command of a private host, if it is run
// under that name.
func init() {
	if filepath.Base(os.Args[0]) != "systemctl" {
		return
	}
	c := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", testSystemdSocket)
	}}}
	res, err := c.PostForm("http://systemd/", url.Values{"arg": os.Args[1:]})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	io.Copy(os.Stdout, res.Body)
	if res.StatusCode != http.StatusOK {
		os.Exit(1)
	}
	os.Exit(0)
}

// testSystemd is a private host's stand-in for systemd. It runs extra slots.
type testSystemd struct {
	t *testing.T

	mu      sync.Mutex
	daemons map[string]*testDaemon // that run, by slot
	atBoot  map[string]bool        // slots that start at boot
	flags   map[string]string      // more flags of tailscaled, by slot
	refuse  string                 // if set, the message with which it refuses to start or stop anything
	calls   []string               // to start or stop something
}

// newTestSystemd puts a systemctl command and the given tailscale command on a
// private host.
func newTestSystemd(t *testing.T, tailscale string) *testSystemd {
	t.Helper()
	s := &testSystemd{t: t, daemons: map[string]*testDaemon{}, atBoot: map[string]bool{}, flags: map[string]string{}}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const bin = "/run/bin"
	if err := errors.Join(os.Mkdir(bin, 0755), os.Symlink(tailscale, bin+"/tailscale"), os.Symlink(exe, bin+"/systemctl")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	ln, err := net.Listen("unix", testSystemdSocket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return s
}

func (s *testSystemd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	args := r.Form["arg"]
	if len(args) < 3 || args[0] != "--no-ask-password" {
		// The LocalAPI's client asks about slot 0 when it can't connect.
		http.Error(w, "not a command for this", http.StatusBadRequest)
		return
	}
	args = args[1:]
	s.mu.Lock()
	defer s.mu.Unlock()
	slot, ok := strings.CutPrefix(args[len(args)-1], "tailscaled@")
	slot, ok2 := strings.CutSuffix(slot, ".service")
	if !ok || !ok2 {
		http.Error(w, "wrong unit", http.StatusBadRequest)
		return
	}
	switch cmd := strings.Join(args[:len(args)-1], " "); cmd {
	case "show --property=ActiveState --value":
		if s.daemons[slot] != nil {
			fmt.Fprintln(w, "active")
		} else {
			fmt.Fprintln(w, "inactive")
		}
	case "show --property=WantedBy --property=RequiredBy --value":
		if s.atBoot[slot] {
			fmt.Fprintln(w, "multi-user.target")
		}
		fmt.Fprintln(w)
	case "start", "stop":
		s.calls = append(s.calls, cmd+" "+slot)
		if s.refuse != "" {
			http.Error(w, s.refuse, http.StatusForbidden)
			return
		}
		if d := s.daemons[slot]; cmd == "start" && d == nil {
			s.daemons[slot] = startDaemon(s.t, onThisHost, "slot"+slot, "--port=0 --slot="+slot+" "+s.flags[slot], "/run/tailscale-"+slot+"/tailscaled.sock")
		} else if cmd == "stop" && d != nil {
			if err := d.stop(syscall.SIGTERM); err != nil {
				s.t.Errorf("slot %s: %v", slot, err)
			}
			delete(s.daemons, slot)
		}
	default:
		http.Error(w, "unknown command "+cmd, http.StatusBadRequest)
	}
}

// daemon returns the tailscaled of an extra slot, or nil if it doesn't run.
func (s *testSystemd) daemon(slot string) *testDaemon {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.daemons[slot]
}

// do starts or stops an extra slot.
func (s *testSystemd) do(cmd, slot string) {
	s.t.Helper()
	if out, err := exec.Command("systemctl", "--no-ask-password", cmd, "tailscaled@"+slot+".service").CombinedOutput(); err != nil {
		s.t.Fatalf("systemctl %s: %v\n%s", cmd, err, out)
	}
	s.takeCalls()
}

func (s *testSystemd) setRefuse(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = msg
}

func (s *testSystemd) setAtBoot(slot string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.atBoot[slot] = true
}

func (s *testSystemd) setFlags(slot, flags string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flags[slot] = flags
}

// takeCalls returns what systemd was asked to start and stop since the last time.
func (s *testSystemd) takeCalls() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.calls = nil }()
	return strings.Join(s.calls, ", ")
}

// tailscaleCommand is a running tailscale command.
type tailscaleCommand struct {
	proc *os.Process
	done chan struct{}
	err  error // how it ended, once done is closed

	mu  sync.Mutex
	out bytes.Buffer
}

func (c *tailscaleCommand) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(p)
}

func (c *tailscaleCommand) output() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.String()
}

// startTailscale starts a tailscale command. On a private host, nothing but the
// test's control servers can be reached.
func startTailscale(t *testing.T, args string) *tailscaleCommand {
	t.Helper()
	return startTailscaleAs(t, 0, args)
}

// startTailscaleAs is startTailscale for a user with the given ID. Only root can
// read all files, but for tailscaled, they are the same user.
func startTailscaleAs(t *testing.T, uid int, args string) *tailscaleCommand {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	c := &tailscaleCommand{done: make(chan struct{})}
	cmd := exec.CommandContext(ctx, "tailscale", strings.Fields(args)...)
	cmd.Stdout, cmd.Stderr = c, c
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if uid != 0 {
		// To map user IDs, os/exec writes to /proc.
		if err := unix.MountSetattr(unix.AT_FDCWD, "/proc", 0, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := unix.MountSetattr(unix.AT_FDCWD, "/proc", 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
				t.Error(err)
			}
		}()
		cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: uid, Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: uid, Size: 1}}
	}
	started := make(chan error)
	go func() {
		// The kernel kills the process when the thread that started it ends.
		runtime.LockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			c.err = cmd.Wait()
			close(c.done)
		}
	}()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	c.proc = cmd.Process
	return c
}

// wait waits until the command ends, and returns how it did.
func (c *tailscaleCommand) wait() error {
	<-c.done
	return c.err
}

var authURL = regexp.MustCompile(`http://\S+/auth/\w+\n`)

// awaitLink waits until the command prints a login link, and returns that.
func (c *tailscaleCommand) awaitLink(t *testing.T) (link string) {
	t.Helper()
	if err := tstest.WaitFor(20*time.Second, func() error {
		link = strings.TrimSpace(authURL.FindString(c.output()))
		if link == "" {
			return fmt.Errorf("no login link in %q", c.output())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return link
}

// savedLogin describes what a tailscaled has saved: its logins, the keys and
// settings of each one, and which one it uses.
func (d *testDaemon) savedLogin(t *testing.T) string {
	t.Helper()
	prefs, err1 := d.GetPrefs(t.Context())
	current, all, err2 := d.ProfileStatus(t.Context())
	st, err3 := d.StatusWithoutPeers(t.Context())
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatalf("%s: %v", d.name, err)
	}
	dir := "/var/lib/tailscale"
	if n, ok := strings.CutPrefix(d.name, "slot"); ok && n != "0" {
		dir += "-" + n
	}
	file, err := os.ReadFile(dir + "/tailscaled.state")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent([]any{st.BackendState, st.Self.PublicKey, prefs, current, all}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n" + string(file)
}

// TestSlotLogin runs "tailscale login" with real daemons. Above all, it must never
// make slot 0 leave its tailnet.
func TestSlotLogin(t *testing.T) {
	// With the package of the tailscale command in it, this program would have
	// features that tailscaled doesn't have.
	const env = "TS_TEST_TAILSCALE"
	tailscale := os.Getenv(env)
	if tailscale == "" {
		tailscale = filepath.Join(t.TempDir(), "tailscale")
		if out, err := exec.Command("go", "build", "-o", tailscale, "tailscale.com/cmd/tailscale").CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		t.Setenv(env, tailscale)
	}
	if !onPrivateHost(t) {
		return
	}
	addWAN(t)
	systemd := newTestSystemd(t, tailscale)
	derp := runDERP(t)
	newTailnet := func(name string) *testTailnet {
		// tailscaled soon insists on HTTPS for a control server elsewhere.
		tn := newTestTailnetAt(t, "127.0.0.1", name, derp)
		tn.control.RequireAuth = true
		return tn
	}
	main, third := newTailnet("main"), newTailnet("third")
	var holdMaps atomic.Pointer[chan struct{}]
	main.control.HoldMapRequest = func(*tailcfg.MapRequest) func() {
		if hold := holdMaps.Load(); hold != nil {
			<-*hold
		}
		return nil
	}
	// As with Tailscale's own server, two tailnets are on the same one.
	work := &testTailnet{main.control, "work"}
	named := map[key.NodePublic]bool{}
	nameNodes := func(tn *testTailnet) {
		for _, n := range tn.control.AllNodes() {
			if !named[n.Key] && tn == work {
				host, _, _ := strings.Cut(n.Name, ".")
				n.Name = host + ".work.ts.net."
				tn.control.UpdateNode(n)
			}
			named[n.Key] = true
		}
	}
	loginTo := func(tn *testTailnet) string { return "login --login-server=" + tn.control.BaseURL() }

	// run runs a command, and visits the login link if it prints one.
	run := func(args string, tn *testTailnet) (string, error) {
		t.Helper()
		c := startTailscale(t, args)
		if tn != nil {
			link := c.awaitLink(t)
			nameNodes(tn)
			if !tn.control.CompleteAuth(link) {
				t.Fatalf("%s: %s isn't a login link", args, link)
			}
		}
		err := c.wait()
		return c.output(), err
	}
	mustRun := func(args string, tn *testTailnet) string {
		t.Helper()
		out, err := run(args, tn)
		if err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
		return out
	}
	contains := func(what, out string, want ...string) {
		t.Helper()
		for _, want := range want {
			if !strings.Contains(out, want) {
				t.Errorf("%s printed\n%s\nwant %q", what, out, want)
			}
		}
	}
	calls := func(what, want string) {
		t.Helper()
		if got := systemd.takeCalls(); got != want {
			t.Errorf("%s: systemctl did %q; want %q", what, got, want)
		}
	}

	cantConnect, err := run(loginTo(main), nil)
	if err == nil || !strings.HasPrefix(cantConnect, "Failed to connect to local Tailscale daemon") || strings.Contains(strings.ToLower(cantConnect), "slot") {
		t.Errorf("login without tailscaled: %v\n%s\nwant the usual error", err, cantConnect)
	}
	calls("login without tailscaled", "")

	slot0 := startSlot(t, 0)
	if out := mustRun(loginTo(main), main); strings.Contains(strings.ToLower(out), "slot") {
		t.Errorf("the first login printed\n%s\nwant nothing about slots", out)
	}
	calls("the first login", "")

	saved := map[*testDaemon]string{slot0: slot0.savedLogin(t)}
	unchanged := func(what string) {
		t.Helper()
		for d, want := range saved {
			if got := d.savedLogin(t); got != want {
				t.Fatalf("after %s, %s has\n%s\nwant\n%s", what, d.name, got, want)
			}
		}
	}

	// Logins that don't succeed leave nothing behind.
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		c := startTailscale(t, loginTo(work))
		c.awaitLink(t)
		c.proc.Signal(sig)
		what := "login that " + sig.String() + " ends"
		if err := c.wait(); err == nil {
			t.Errorf("%s succeeded", what)
		}
		beforeLink, _, _ := strings.Cut(c.output(), "To authenticate")
		contains(what, beforeLink, "in slot 1.", "Slot 0, main.ts.net (", ": tailscale up --force-reauth\n")
		contains(what, c.output(), "interrupted; slot 1 has no login")
		calls(what, "start 1, stop 1")
		unchanged(what)
	}
	for _, args := range []string{"--timeout=1s", "--slot=1 --timeout=1s", "--hostname=not_a_name!", "--auth-key=file:/nonexistent"} {
		if out, err := run(loginTo(work)+" "+args, nil); err == nil {
			t.Errorf("login %s: %s\nwant an error", args, out)
		}
		calls(args, "start 1, stop 1")
		unchanged(args)
	}
	systemd.setRefuse("Access denied")
	out, err := run(loginTo(work), nil)
	if err == nil {
		t.Error("login succeeded without the right to start a service")
	}
	contains("login without rights", out, "'systemctl start tailscaled@1.service' failed", "Access denied")
	calls("login without rights", "start 1, stop 1")
	unchanged("login without rights")
	systemd.setRefuse("")

	// These change nothing at all.
	nothing := []string{
		"login status",
		"login stauts",
		"login status now",
		"login --slot=0 stauts",
		"login --accept-routes stauts",
		"--socket=/run/tailscale/tailscaled.sock login stauts",
		"--socket=/run/tailscale/tailscaled.sock login status",
		"login --exit-node=100.64.0.1",
		"login --advertise-routes=10.0.0.0/8",
		"login --nosuchflag",
		"login --help",
		"login --slot=64",
	}
	for _, args := range nothing {
		run(args, nil)
		calls(args, "")
		unchanged(args)
	}

	out = mustRun(loginTo(work)+" --accept-routes", work)
	contains("the second login", out, "in slot 1.", "Slot 1 doesn't start at boot.", "systemctl enable tailscaled@1", "NixOS")
	calls("the second login", "start 1")
	slot1 := systemd.daemon("1")
	saved[slot1] = slot1.savedLogin(t)
	unchanged("the second login")
	for _, args := range append(nothing, "login --slot=1", "--slot=1 login") {
		run(args, nil)
		calls(args, "")
		unchanged(args)
	}

	// A slot stays in use whatever its state.
	status := func(want ...string) {
		t.Helper()
		var out string
		if err := tstest.WaitFor(20*time.Second, func() error {
			out = mustRun("login status", nil)
			for i, want := range want {
				if !regexp.MustCompile(fmt.Sprintf(`(?m)^%d +%s$`, i, want)).MatchString(out) {
					return fmt.Errorf("login status printed\n%s\nwant %q in slot %d", out, want, i)
				}
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
		contains("login status", out, fmt.Sprintf("would use slot %d.", len(want)))
	}
	const connected0, account = `main\.ts\.net +user-\d+@fake-control\.example\.net  connected`, `work\.ts\.net +user-\d+@fake-control\.example\.net  `
	inUse := func(state, suggest string) {
		t.Helper()
		status(connected0, account+state)
		out, err := run("login --slot=1", nil)
		if err == nil {
			t.Errorf("%s: login --slot=1 succeeded: %s", state, out)
		}
		contains(state+": login --slot=1", out, "slot 1 has a login already: work.ts.net", "'"+suggest+"'", "'tailscale --slot=1 logout'")
		calls(state, "")
		out, err = run(loginTo(third)+" --timeout=1s", nil)
		if err == nil {
			t.Errorf("%s: login succeeded: %s", state, out)
		}
		contains(state+": login", out, "in slot 2.", "Slot 1, work.ts.net (", ": tailscale --slot=1 up --force-reauth\n")
		calls(state, "start 2, stop 2")
		unchanged(state)
	}
	inUse("connected", "tailscale --slot=1 up")
	mustRun("down --slot=1", nil)
	saved[slot1] = slot1.savedLogin(t)
	inUse("stopped", "tailscale --slot=1 up")
	mustRun("up --slot=1", nil)
	st, err := slot1.StatusWithoutPeers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	n := work.control.Node(st.Self.PublicKey)
	n.KeyExpiry = time.Now().Add(-time.Minute)
	work.control.UpdateNode(n)
	status(connected0, account+"key expired")
	saved[slot1] = slot1.savedLogin(t)
	inUse("key expired", "tailscale --slot=1 up --force-reauth")
	mustRun("up --slot=1 --force-reauth --accept-routes --login-server="+work.control.BaseURL(), work)
	delete(saved, slot1)
	systemd.do("stop", "1")
	inUse("service not running", "tailscale --slot=1 up")

	// Its state can say nothing about the login.
	const state1 = "/var/lib/tailscale-1/tailscaled.state"
	good, err := os.ReadFile(state1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state1, []byte(`{"key": {}, "nonce": "", "data": ""}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{loginTo(third), "login --slot=1"} {
		if out, err := run(args, nil); err == nil || !strings.Contains(out, "can't tell whether slot 1 has a login") {
			t.Errorf("%s with an unknown slot 1: %v\n%s", args, err, out)
		}
		calls(args, "")
		unchanged(args)
	}
	contains("login status", mustRun("login status", nil), "Can't read everything about slot 1")
	if err := os.WriteFile(state1, good, 0600); err != nil {
		t.Fatal(err)
	}
	systemd.do("start", "1")
	status(connected0, account+"connected")
	slot1 = systemd.daemon("1")
	saved[slot1] = slot1.savedLogin(t)

	// A tailnet can't have two slots.
	out, err = run(loginTo(work), work)
	if err == nil {
		t.Error("two slots are in the same tailnet")
	}
	contains("login to the same tailnet", out, "slot 1 is in work.ts.net already, so this login was undone")
	calls("login to the same tailnet", "start 2, stop 2")
	unchanged("login to the same tailnet")
	status(connected0, account+"connected")

	// Until the control server has named the tailnet, there is no login.
	hold := make(chan struct{})
	holdMaps.Store(&hold)
	out, err = run(loginTo(work)+" --timeout=3s", work)
	if err == nil {
		t.Errorf("login succeeded before it is known which tailnet it is for: %s", out)
	}
	holdMaps.Store(nil)
	close(hold)
	calls("login that waits for a tailnet", "start 2, stop 2")
	unchanged("login that waits for a tailnet")
	status(connected0, account+"connected")

	// But another control server can have one with the same name.
	other := newTailnet("work")
	systemd.setAtBoot("2")
	if out := mustRun(loginTo(other), other); strings.Contains(out, "at boot") {
		t.Errorf("login to a slot that starts at boot printed\n%s", out)
	}
	calls("login to a third tailnet", "start 2")
	unchanged("login to a third tailnet")
	status(connected0, account+"connected", account+"connected")

	// A unit file can put a slot's state elsewhere.
	const dir2, otherDir = "/var/lib/tailscale-2", "/var/lib/other-dir"
	systemd.do("stop", "2")
	if err := os.Rename(dir2, otherDir); err != nil {
		t.Fatal(err)
	}
	systemd.setFlags("2", "--statedir="+otherDir)
	out, err = run(loginTo(third), nil)
	if err == nil {
		t.Error("login succeeded in a slot that has a login")
	}
	contains("login with another state directory", out, "slot 2 has a login already: work.ts.net")
	calls("login with another state directory", "start 2, stop 2")
	if err := errors.Join(os.RemoveAll(dir2), os.Rename(otherDir, dir2)); err != nil {
		t.Fatal(err)
	}
	systemd.setFlags("2", "")
	systemd.do("start", "2")
	status(connected0, account+"connected", account+"connected")

	// It has a login while it waits for the approval of an admin.
	approve := newTailnet("approve")
	approve.control.RequireMachineAuth = true
	out, err = run(loginTo(approve)+" --timeout=5s", approve)
	if err == nil {
		t.Error("login succeeded without approval")
	}
	contains("login without approval", out, "slot 3 has a login, but isn't connected yet")
	calls("login without approval", "start 3")
	const approval = `approve\.ts\.net  \S+  needs approval`
	status(connected0, account+"connected", account+"connected", approval)

	// After a logout, a slot is free, whether its service runs or not.
	mustRun("logout --slot=1", nil)
	delete(saved, slot1)
	c := startTailscale(t, loginTo(work))
	c.awaitLink(t)
	c.proc.Signal(syscall.SIGINT)
	c.wait()
	contains("login after logout", c.output(), "in slot 1.")
	calls("login after logout", "")
	if st, err := slot1.StatusWithoutPeers(t.Context()); err != nil || st.AuthURL != "" {
		t.Errorf("after an interrupted login, slot 1 still waits for %q (%v)", st.AuthURL, err)
	}
	systemd.do("stop", "1")
	mustRun(loginTo(work), work)
	calls("login after logout", "start 1")
	unchanged("login after logout")

	// A slot with a saved login that isn't in use can use it again, or be freed.
	slot1 = systemd.daemon("1")
	saved1 := slot1.savedLogin(t)
	current, _, err := slot1.ProfileStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	switch1 := "tailscale --slot=1 switch " + string(current.ID)
	notInUse := func() {
		t.Helper()
		if err := slot1.SwitchToEmptyProfile(t.Context()); err != nil {
			t.Fatal(err)
		}
		status(connected0, "work.* not in use; to use it, run '"+switch1+"'", account+"connected", approval)
	}
	notInUse()
	out, err = run("login --slot=1", nil)
	if err == nil {
		t.Error("login --slot=1 succeeded though the slot has a login")
	}
	contains("login --slot=1 with a login that isn't in use", out, "slot 1 has a login already: work.ts.net", "run '"+switch1+"'", "run 'tailscale --slot=1 logout' after that")
	out, _ = run(loginTo(third)+" --timeout=1s", nil)
	contains("login with a login that isn't in use", out, "in slot 4.", ", not in use): "+switch1+"\n")
	calls("logins with one that isn't in use", "start 4, stop 4")
	mustRun(strings.TrimPrefix(switch1, "tailscale "), nil)
	status(connected0, account+"connected", account+"connected", approval)
	if got := slot1.savedLogin(t); got != saved1 {
		t.Errorf("after the switch, slot 1 has\n%s\nwant\n%s", got, saved1)
	}
	if out, err := run(strings.TrimPrefix(switch1, "tailscale "), nil); err == nil || !strings.Contains(out, "an extra slot has only one account") {
		t.Errorf("switch with a login in use: %v\n%s", err, out)
	}
	// Other commands don't get there.
	notInUse()
	mustRun("logout --slot=1", nil)
	run("up --slot=1 --timeout=1s --login-server="+work.control.BaseURL(), nil)
	notInUse()
	mustRun(strings.TrimPrefix(switch1, "tailscale "), nil)
	mustRun("logout --slot=1", nil)
	contains("login status after a switch and logout", mustRun("login status", nil), "\n1 ", "no login\n", "would use slot 1.")
	mustRun(loginTo(work), work)
	calls("login after a switch and logout", "")

	// If slot 0's tailscaled doesn't answer, it may still have a login, and it
	// may be back a moment later. That user has the right to change it.
	const dir0, socket9 = "/var/lib/tailscale", "/run/tailscale-9/tailscaled.sock"
	saved0 := slot0.savedLogin(t)
	delete(saved, slot0)
	stop0 := func() {
		t.Helper()
		if err := slot0.stop(syscall.SIGTERM); err != nil {
			t.Error(err)
		}
	}
	for _, tt := range []struct {
		name  string
		uid   int
		flags string // of slot 0's tailscaled
		setup func() error
		undo  func() error
		note  string // from login status
	}{
		{
			"root", 0, "",
			func() error { return nil },
			func() error { return nil },
			"",
		},
		{
			"state-elsewhere", 0, "--statedir=" + otherDir,
			func() error { return os.Rename(dir0, otherDir) },
			func() error { return errors.Join(os.RemoveAll(dir0), os.Rename(otherDir, dir0)) },
			"there is no login in " + dir0 + "/tailscaled.state",
		},
		{
			"other-user", 1000, "",
			func() error { return errors.Join(os.Chmod(dir0, 0), os.Chmod("/var/lib", 0555)) },
			func() error { return errors.Join(os.Chmod(dir0, 0700), os.Chmod("/var/lib", 0755)) },
			"open " + dir0 + "/tailscaled.state: permission denied",
		},
	} {
		stop0()
		if err := tt.setup(); err != nil {
			t.Fatal(err)
		}
		runAs := func(args string) (string, error) {
			c := startTailscaleAs(t, tt.uid, args)
			err := c.wait()
			return c.output(), err
		}
		if out, err := runAs(loginTo(third) + " --timeout=1s"); err == nil || !strings.Contains(out, cantConnect) {
			t.Errorf("%s: login without slot 0's tailscaled: %v\n%s\nwant\n%s", tt.name, err, out, cantConnect)
		}
		out, err := runAs("login status")
		if err != nil {
			t.Error(err)
		}
		contains(tt.name+": login status", out, tt.note)
		if strings.Contains(out, "would use") || !regexp.MustCompile(`(?m)^0 .* service not running$`).MatchString(out) {
			t.Errorf("%s: login status without slot 0's tailscaled printed\n%s", tt.name, out)
		}

		// While this doesn't answer, login waits for it.
		if err := os.MkdirAll(filepath.Dir(socket9), 0755); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", socket9)
		if err != nil {
			t.Fatal(err)
		}
		c := startTailscaleAs(t, tt.uid, loginTo(third)+" --timeout=5s")
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		slot0 = startDaemon(t, onThisHost, "slot0", "--port=0 "+tt.flags, "/run/tailscale/tailscaled.sock")
		conn.Close()
		ln.Close()
		if err := c.wait(); err == nil || !strings.Contains(c.output(), "but now it does; try again") {
			t.Errorf("%s: login while slot 0's tailscaled starts: %v\n%s", tt.name, err, c.output())
		}
		calls(tt.name, "")
		if current, _, err := slot0.ProfileStatus(t.Context()); err != nil || current.NetworkProfile.MagicDNSName != "main.ts.net" {
			t.Errorf("%s: after that, slot 0 uses the login %+v, %v; want main.ts.net", tt.name, current, err)
		}
		stop0()
		if err := tt.undo(); err != nil {
			t.Fatal(err)
		}
		slot0 = startSlot(t, 0)
		status(connected0, account+"connected", account+"connected", approval)
		if got := slot0.savedLogin(t); got != saved0 {
			t.Fatalf("%s: slot 0 has\n%s\nwant\n%s", tt.name, got, saved0)
		}
	}

	// Only these do what the stock command does.
	accounts := func(want ...string) {
		t.Helper()
		_, all, err := slot0.ProfileStatus(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range all {
			got = append(got, p.NetworkProfile.MagicDNSName)
		}
		if !slices.Equal(got, want) {
			t.Errorf("slot 0 has %q; want %q", got, want)
		}
	}
	mustRun("--slot=0 "+loginTo(third), third)
	accounts("main.ts.net", "third.ts.net")
	fifth := newTailnet("fifth")
	mustRun("--socket=/run/tailscale/tailscaled.sock "+loginTo(fifth), fifth)
	accounts("main.ts.net", "third.ts.net", "fifth.ts.net")
	contains("login status", mustRun("login status", nil), "fifth.ts.net", "main.ts.net", "not in use; to use it, run 'tailscale switch ")
	contains("login to another slot's tailnet", mustRun("--slot=0 "+loginTo(other), other), "Slot 2 is in this tailnet too. To make slot 2 leave it, run 'tailscale --slot=2 logout'.")
	calls("login --slot=0", "")

	// Slot 0 is free once it has left all its tailnets.
	mustRun("logout", nil)
	out, err = run(loginTo(third)+" --timeout=1s", nil)
	if err == nil {
		t.Error("login succeeded within a second")
	}
	contains("login with accounts in slot 0", out, "in slot 4.", "Slot 0, ", ", not in use): tailscale switch ")
	calls("login with accounts in slot 0", "start 4, stop 4")
	accounts("main.ts.net", "third.ts.net", "fifth.ts.net")
	_, all, err := slot0.ProfileStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range all {
		if err := errors.Join(slot0.SwitchProfile(t.Context(), p.ID), slot0.Logout(t.Context())); err != nil {
			t.Fatal(err)
		}
	}
	out, err = run(loginTo(work), work)
	if err == nil {
		t.Error("slots 0 and 1 are in the same tailnet")
	}
	contains("login to slot 1's tailnet", out, "slot 1 is in work.ts.net already, so this login was undone")
	out, err = run(loginTo(approve)+" --timeout=3s", approve)
	if err == nil {
		t.Error("slots 0 and 3 are in the same tailnet")
	}
	contains("login to slot 3's tailnet", out, "slot 3 is in approve.ts.net already, so this login was undone")
	accounts()
	if out := mustRun(loginTo(main), main); strings.Contains(strings.ToLower(out), "slot") {
		t.Errorf("login to a free slot 0 printed\n%s\nwant nothing about slots", out)
	}
	accounts("main.ts.net")
	calls("login to a free slot 0", "")
}
