// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"tailscale.com/client/local"
	"tailscale.com/feature"
	"tailscale.com/net/tstun"
	"tailscale.com/paths"
	"tailscale.com/tstest"
	"tailscale.com/util/linuxfw"
	"tailscale.com/util/testenv"
)

const (
	tailscaledArgsEnv = "TS_TEST_TAILSCALED_ARGS"
	printArgsEnv      = "TS_TEST_TAILSCALED_PRINT_ARGS"
)

// TestHelperTailscaled isn't a test. It is how other tests run tailscaled's main
// function in a process of its own.
func TestHelperTailscaled(t *testing.T) {
	flags, ok := os.LookupEnv(tailscaledArgsEnv)
	if !ok {
		t.Skip("only for use by other tests")
	}
	// Without the flags of a test, tailscaled does all that it does outside of
	// one. For example, it obeys system policies.
	realFlags := flag.NewFlagSet("tailscaled", flag.ExitOnError)
	flag.VisitAll(func(f *flag.Flag) {
		if !strings.HasPrefix(f.Name, "test.") {
			realFlags.Var(f.Value, f.Name, f.Usage)
		}
	})
	printArgs := os.Getenv(printArgsEnv) != ""
	if printArgs {
		feature.HookSystemdStatus.SetForTest(func(format string, args ...any) {
			fmt.Printf("status: "+format+"\n", args...)
		})
		// tailscaled runs this hook when it has settled its arguments.
		loadSyspolicy.SetForTest(func() {
			fmt.Printf("%+v\n", args)
			feature.SystemdStatus("Stopped; run 'tailscale %s' to log in", "up")
			fmt.Println(slotArgsLine(args.tunname, args.socketpath, statePathOrDefault(), os.Getenv("STATE_DIRECTORY")), "policy="+syspolicyFile)
			os.Exit(0)
		})
	}
	flag.CommandLine = realFlags
	if !printArgs && testenv.InTest() {
		t.Fatal("tailscaled would run as in a test")
	}
	os.Args = append([]string{"tailscaled", "--no-logs-no-support"}, strings.Fields(flags)...)
	main()
}

// tailscaled returns a command that runs tailscaled with the given flags. Use it
// only on a private host.
func tailscaled(t *testing.T, flags string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHelperTailscaled$")
	cmd.Env = append(os.Environ(), tailscaledArgsEnv+"="+flags)
	if strings.Contains(flags, "--slot") { // As in the unit file.
		cmd.Env = append(cmd.Env, "TS_DISABLE_FEATURE="+slotDisabledFeatures)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}

func slotArgsLine(tun, socket, state, logs string) string {
	return fmt.Sprintf("tun=%s socket=%s state=%s logs=%s", tun, socket, state, logs)
}

func TestSlotFlag(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	runEnv := func(stateDirectory, flags string) (string, error) {
		cmd := tailscaled(t, flags)
		cmd.Env = append(cmd.Env, printArgsEnv+"=1", "STATE_DIRECTORY="+stateDirectory)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	run := func(flags string) (string, error) { return runEnv("", flags) }

	stock, err := run("")
	if err != nil {
		t.Fatalf("without --slot: %v\n%s", err, stock)
	}
	const policy0 = " policy=/etc/tailscale/syspolicy.json"
	if want := slotArgsLine("tailscale0", paths.DefaultTailscaledSocket(), paths.DefaultTailscaledStateFile(), "") + policy0; !strings.Contains(stock, want) {
		t.Errorf("without --slot:\n%s\nwant:\n%s", stock, want)
	}

	const (
		sock1  = "/run/tailscale-1/tailscaled.sock"
		state1 = "/var/lib/tailscale-1/tailscaled.state"
		logs1  = "/var/lib/tailscale-1"
	)
	// Things that aren't slot 0's, even if they look like it.
	for _, dir := range []string{"/run/tailscaled", "/var/lib/tailscale-64", "/run/links"} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"/run/links/own":      "/var/lib/tailscale-1",
		"/run/links/lib":      "/var/lib",
		"/run/links/relative": "../../var/lib/tailscale/x",
		"/run/links/dangling": "/var/lib/tailscale-2",
		"/run/links/self":     "/run/links/self",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	const policy1 = " policy=/etc/tailscale-1/syspolicy.json"
	for _, tt := range []struct{ flags, want string }{
		{"--slot=1", slotArgsLine("tailscale1", sock1, state1, logs1) + policy1},
		{"--slot 1 --slot 1", slotArgsLine("tailscale1", sock1, state1, logs1)},
		{"--slot=63", slotArgsLine("tailscale63", "/run/tailscale-63/tailscaled.sock", "/var/lib/tailscale-63/tailscaled.state", "/var/lib/tailscale-63") + " policy=/etc/tailscale-63/syspolicy.json"},
		{"--slot=1 --tun=tailscale1", slotArgsLine("tailscale1", sock1, state1, logs1)},
		{"--slot=1 --socket=/run/s", slotArgsLine("tailscale1", "/run/s", state1, logs1)},
		{"--socket=/run/s --slot=1", slotArgsLine("tailscale1", "/run/s", state1, logs1)},
		{"--slot=1 --statedir=/run/d", slotArgsLine("tailscale1", sock1, "/run/d/tailscaled.state", "/run/d")},
		{"--statedir=/run/d --slot=1", slotArgsLine("tailscale1", sock1, "/run/d/tailscaled.state", "/run/d")},
		{"--slot=1 --statedir=/run/d/../e", slotArgsLine("tailscale1", sock1, "/run/e/tailscaled.state", "/run/e")},
		{"--slot=1 --statedir=/run/links/own", slotArgsLine("tailscale1", sock1, "/run/links/own/tailscaled.state", "/run/links/own")},
		{"--slot=1 --statedir=/var/lib/tailscale-64", slotArgsLine("tailscale1", sock1, "/var/lib/tailscale-64/tailscaled.state", "/var/lib/tailscale-64")},
		{"--slot=1 --socket=/run/tailscaled/s", slotArgsLine("tailscale1", "/run/tailscaled/s", state1, logs1)},
		{"--slot=1 --state=/var/lib/tailscale-1/other", slotArgsLine("tailscale1", sock1, "/var/lib/tailscale-1/other", logs1)},
		{"--slot=1 --syspolicy-file=/run/p", slotArgsLine("tailscale1", sock1, state1, logs1) + " policy=/run/p"},
		{"--slot=1 --syspolicy-file=", slotArgsLine("tailscale1", sock1, state1, logs1) + " policy="},
		{"--slot=1 --state=mem:", slotArgsLine("tailscale1", sock1, "mem:", logs1)},
		{"--state=mem: --slot=1", slotArgsLine("tailscale1", sock1, "mem:", logs1)},
	} {
		got, err := run(tt.flags)
		if !strings.Contains(tt.want, " policy=") {
			got = strings.TrimSuffix(got, policy1)
		}
		if err != nil || !strings.HasSuffix(got, "\n"+tt.want) {
			t.Errorf("with %s: %v\n%s\nwant:\n%s", tt.flags, err, got, tt.want)
		}
	}
	if !strings.Contains(stock, "status: Stopped; run 'tailscale up' to log in\n") {
		t.Errorf("without --slot:\n%s\nwant the stock status", stock)
	}
	if got, err := run("--slot=1"); err != nil || !strings.Contains(got, "status: Stopped; run 'tailscale --slot=1 up' to log in\n") {
		t.Errorf("with --slot=1: %v\n%s\nwant a status that names the slot", err, got)
	}

	for _, tt := range []struct{ flags, wantErr string }{
		{"--slot=0", "leave --slot out"},
		{"--slot=0 --slot=1", "leave --slot out"},
		{"--slot=1 --slot=0", "leave --slot out"},
		{"--slot=0 --cleanup", "leave --slot out"},
		{"--slot=", "invalid slot"},
		{"--slot=64", "invalid slot"},
		{"--slot=-1", "invalid slot"},
		{"--slot=01", "invalid slot"},
		{"--slot=1 --slot=2", "already set to 1"},
		{"--slot=1 --tun=tailscale0", "can use only tailscale1"},
		{"--tun=tailscale2 --slot=1", "can use only tailscale1"},
		{"--slot=1 --tun=foo", "can use only tailscale1"},
		{"--slot=1 --tun=tap:tap0", "can use only tailscale1"},
		{"--slot=1 --tun=userspace-networking", "can use only tailscale1"},
		{"--slot=1 --tun=tailscale1,userspace-networking", "can use only tailscale1"},
		{"--slot=1 --tun=", "can use only tailscale1"},
		{"--slot=1 --cleanup --tun=foo", "can use only tailscale1"},
		{"--slot=1 --statedir=", "--statedir is empty"},
		{"--slot=1 --statedir= --state=/var/lib/tailscale/tailscaled.state", "--statedir is empty"},
		{"--slot=1 --state=/var/lib/tailscale/tailscaled.state", "--state=/var/lib/tailscale/tailscaled.state: that belongs to slot 0"},
		{"--slot=1 --state=tpmseal:/var/lib/tailscale/tailscaled.state", "belongs to slot 0"},
		{"--slot=1 --statedir=/var/lib/tailscale", "belongs to slot 0"},
		{"--slot=1 --statedir=/var/lib/tailscale/", "belongs to slot 0"},
		{"--slot=1 --statedir=/var/lib/tailscale-1/../tailscale", "belongs to slot 0"},
		{"--slot=1 --statedir=/var/lib/tailscale/new", "belongs to slot 0"},
		{"--slot=1 --statedir=/var/lib/tailscale-63", "belongs to slot 63"},
		{"--slot=1 --statedir=/run/links/lib/tailscale", "belongs to slot 0"},
		{"--slot=1 --statedir=/run/links/relative", "belongs to slot 0"},
		{"--slot=1 --statedir=/run/links/dangling", "belongs to slot 2"},
		{"--slot=2 --statedir=/run/links/own", "belongs to slot 1"},
		{"--slot=1 --socket=/run/tailscale/tailscaled.sock", "belongs to slot 0"},
		{"--slot=1 --socket=/var/run/tailscale/tailscaled.sock", "belongs to slot 0"},
		{"--slot=1 --socket=/run/tailscale-2/tailscaled.sock", "belongs to slot 2"},
		{"--slot=1 --syspolicy-file=/etc/tailscale/syspolicy.json", "belongs to slot 0"},
		{"--slot=1 --syspolicy-file=/etc/tailscale-2/syspolicy.json", "belongs to slot 2"},
		{"--slot=1 --cleanup --statedir=/var/lib/tailscale", "belongs to slot 0"},
	} {
		if got, err := run(tt.flags); err == nil || !strings.Contains(got, tt.wantErr) {
			t.Errorf("with %s: %v\n%s\nwant an error with %q", tt.flags, err, got, tt.wantErr)
		}
	}

	// systemd sets STATE_DIRECTORY, and what is started from its services
	// inherits it.
	if got, err := runEnv("/var/lib/tailscale", ""); err != nil {
		t.Errorf("slot 0 with its own state directory: %v\n%s", err, got)
	}
	for dir, wantErr := range map[string]string{
		"/var/lib/tailscale-1": "",
		"/run/links/self":      "", // which leads nowhere
		"/var/lib/tailscale":   "belongs to slot 0",
		"/var/lib/tailscale-2": "belongs to slot 2",
	} {
		got, err := runEnv(dir, "--slot=1")
		if (err != nil) != (wantErr != "") || !strings.Contains(got, wantErr) {
			t.Errorf("--slot=1 with STATE_DIRECTORY=%s: %v\n%s\nwant error %q", dir, err, got, wantErr)
		}
	}
}

// addSlot0Firewall installs the firewall rules of slot 0.
func addSlot0Firewall(t *testing.T) {
	t.Helper()
	fw, err := linuxfw.New(t.Logf, "nftables")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(fw.AddChains(), fw.AddBase("tailscale0"), fw.AddHooks()); err != nil {
		t.Fatal(err)
	}
}

// addSlot0DNS makes /etc/resolv.conf what slot 0 makes of it on a host without
// systemd-resolved.
func addSlot0DNS(t *testing.T) {
	t.Helper()
	for name, data := range map[string]string{
		"/etc/resolv.conf":                      "# resolv.conf(5) file generated by tailscale\nnameserver 100.100.100.100\n",
		"/etc/resolv.pre-tailscale-backup.conf": "nameserver 192.0.2.53\n",
	} {
		if err := os.WriteFile(name, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

// hostDNS returns the contents of /etc/resolv.conf and of any files beside it.
func hostDNS(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("/etc/*")
	if err != nil {
		t.Fatal(err)
	}
	var ret strings.Builder
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&ret, "%s:\n%s", name, data)
	}
	return ret.String()
}

// firewallChains lists the host's firewall chains, with the number of rules in
// each.
func firewallChains(t *testing.T) string {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	chains, err := conn.ListChains()
	if err != nil {
		t.Fatal(err)
	}
	var ret strings.Builder
	for _, c := range chains {
		rules, err := conn.GetRules(c.Table, c)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&ret, "family %d: %s %s: %d rules\n", c.Table.Family, c.Table.Name, c.Name, len(rules))
	}
	return ret.String()
}

// TestSlotCleanUp checks that an extra slot removes only what is its own.
func TestSlotCleanUp(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addOthersPolicy(t)
	addSlot0Firewall(t)
	addSlot0DNS(t)
	clean, firewall, resolvConf := hostPolicy(t), firewallChains(t), hostDNS(t)
	if !strings.Contains(firewall, "ts-forward") {
		t.Fatalf("the test's own setup made this firewall:\n%s", firewall)
	}
	addSlot1Policy(t)
	dirty := hostPolicy(t)

	run := func(flags string) {
		t.Helper()
		if out, err := tailscaled(t, flags).CombinedOutput(); err != nil {
			t.Fatalf("tailscaled %s: %v\n%s", flags, err, out)
		}
	}
	check := func(what, wantPolicy string) {
		t.Helper()
		if got := hostPolicy(t); got != wantPolicy {
			t.Errorf("%s: rules and routes:\n%s\nwant:\n%s", what, got, wantPolicy)
		}
		if got := firewallChains(t); got != firewall {
			t.Errorf("%s: firewall:\n%s\nwant:\n%s", what, got, firewall)
		}
		if got := hostDNS(t); got != resolvConf {
			t.Errorf("%s: DNS:\n%s\nwant:\n%s", what, got, resolvConf)
		}
	}

	run("--slot=2 --cleanup")
	ip(t, `
		route add 240.64.0.0/10 dev tailscale0 table 4002
		-6 route add throw fd00:1::/64 table 4002`)
	for _, family := range []string{"-4", "-6"} {
		ip(t, strings.ReplaceAll(`
			F rule add pref 4102 nop protocol kernel
			F rule add pref 3902 iif tailscale0 goto 4102 protocol kernel
			F rule add pref 4002 fwmark 0/0xff0000 lookup 4002 protocol kernel`, "F", family))
	}
	check("after slot 2's cleanup and putting back what it removed", dirty)

	// Slot 1 is running.
	dev, _, err := tstun.New(t.Logf, "tailscale1")
	if err != nil {
		t.Fatal(err)
	}
	running := hostPolicy(t)
	run("--slot=1 --cleanup")
	check("cleanup of a running slot", running)
	out, err := tailscaled(t, "--slot=1").CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("tailscale1 is in use by another process")) {
		t.Errorf("a second tailscaled for slot 1: %v\n%s", err, out)
	}
	check("a second tailscaled for slot 1", running)
	dev.Close()

	os.RemoveAll("/var/lib/tailscale-1") // made by the second tailscaled
	run("--slot=1 --cleanup")
	check("cleanup of slot 1", clean)
	if ents, err := os.ReadDir("/var/lib"); err != nil || len(ents) > 0 {
		t.Errorf("after cleanup, /var/lib has %v, %v; want nothing", ents, err)
	}

	// This is what the slot must avoid. If the stock cleanup no longer does
	// it, the checks above show nothing.
	ip(t, "link del tailscale0")
	run("--cleanup")
	if got := firewallChains(t); strings.Contains(got, "ts-") {
		t.Errorf("the stock cleanup left this firewall:\n%s", got)
	}
	if got, want := hostDNS(t), "/etc/resolv.conf:\nnameserver 192.0.2.53\n"; got != want {
		t.Errorf("the stock cleanup left this DNS:\n%s\nwant:\n%s", got, want)
	}
}

// TestSlotRuns checks that an extra slot keeps its files and its part of the
// host's network configuration apart from slot 0's.
func TestSlotRuns(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addSlot0Firewall(t)
	addOthersPolicy(t)
	addSlot0DNS(t)
	policy, firewall, resolvConf := hostPolicy(t), firewallChains(t), hostDNS(t)
	addSlot1Policy(t) // left by a tailscaled that crashed
	ip(t, "-4 rule add pref 4001 lookup main protocol kernel")
	cmd := tailscaled(t, "--slot=1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lc := &local.Client{Socket: "/run/tailscale-1/tailscaled.sock", UseSocketOnly: true}
	err := tstest.WaitFor(20*time.Second, func() error {
		st, err := lc.StatusWithoutPeers(t.Context())
		if err == nil && st.BackendState != "NeedsLogin" {
			err = fmt.Errorf("state is %s", st.BackendState)
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
	if got, want := slotPolicy(t), lines(slotRules4+`
		240.0.0.0/10 dev tailscale1 proto 2`+slotRules6+`
		fd7a:115c:a201::/48 dev tailscale1 proto 2`); got != want {
		t.Errorf("rules and routes:\n%s\nwant:\n%s", got, want)
	}
	if got := firewallChains(t); got != firewall {
		t.Errorf("firewall:\n%s\nwant:\n%s", got, firewall)
	}
	if got := hostDNS(t); got != resolvConf {
		t.Errorf("DNS:\n%s\nwant:\n%s", got, resolvConf)
	}
	cmd.Process.Signal(syscall.SIGTERM)
	if err := cmd.Wait(); err != nil {
		t.Errorf("tailscaled: %v", err)
	}
	if got := hostPolicy(t); got != policy {
		t.Errorf("rules and routes after stopping:\n%s\nwant:\n%s", got, policy)
	}
	if got := firewallChains(t); got != firewall {
		t.Errorf("firewall after stopping:\n%s\nwant:\n%s", got, firewall)
	}
	if got := hostDNS(t); got != resolvConf {
		t.Errorf("DNS after stopping:\n%s\nwant:\n%s", got, resolvConf)
	}
	if t.Failed() {
		t.Logf("tailscaled's output:\n%s", out.Bytes())
	}

	var files []string
	for _, dir := range []string{"/run", "/var/lib"} {
		if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			files = append(files, path)
			if path != dir && !strings.HasPrefix(path, dir+"/tailscale-1") {
				t.Errorf("made %s", path)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"/tailscaled.state", ".log.conf"} {
		if !slices.ContainsFunc(files, func(f string) bool { return strings.HasSuffix(f, suffix) }) {
			t.Errorf("made %q; want a file ending in %s", files, suffix)
		}
	}
}
