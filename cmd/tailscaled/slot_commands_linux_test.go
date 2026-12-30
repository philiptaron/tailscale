// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/tsaddr"
)

// The test program is also the ssh command of a private host, if it is run under
// that name. It prints its arguments.
func init() {
	if filepath.Base(os.Args[0]) == "ssh" {
		fmt.Println(strings.Join(os.Args[1:], "\n"))
		os.Exit(0)
	}
}

// buildTailscale returns the path of the tailscale command. A test has to call it
// before onPrivateHost.
func buildTailscale(t *testing.T) string {
	t.Helper()
	// With the package of the tailscale command in it, this program would have
	// features that tailscaled doesn't have.
	const env = "TS_TEST_TAILSCALE"
	if tailscale := os.Getenv(env); tailscale != "" {
		return tailscale
	}
	tailscale := filepath.Join(t.TempDir(), "tailscale")
	if out, err := exec.Command("go", "build", "-o", tailscale, "tailscale.com/cmd/tailscale").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	t.Setenv(env, tailscale)
	return tailscale
}

// TestSlotCommands checks with real daemons that the addresses which commands
// print about an extra slot work on this host, and that commands take them.
func TestSlotCommands(t *testing.T) {
	tailscale := buildTailscale(t)
	if !onPrivateHost(t) {
		return
	}
	n := newDaemonNet(t)
	host := tsaddr.Slot(1).ToHost
	newTestSystemd(t, tailscale) // which also puts the command in place
	exe, err1 := os.Executable()
	never, forever, err2 := os.Pipe() // input that doesn't end
	if err := errors.Join(err1, err2, os.Symlink(exe, "/run/bin/ssh")); err != nil {
		t.Fatal(err)
	}
	defer forever.Close()
	defer never.Close()
	// On this host, these names lead to devices in the main tailnet. In slot 1's,
	// others have the same addresses.
	mainNames := map[string]netip.Addr{"main4.example": n.peer4, "main6.example": n.peer6}
	workNames := map[string]netip.Addr{"work4.example": host(n.peer4), "work6.example": host(n.peer6)}
	var hosts strings.Builder
	for _, names := range []map[string]netip.Addr{mainNames, workNames} {
		for name, ip := range names {
			fmt.Fprintln(&hosts, ip, name)
		}
	}
	if err := os.WriteFile("/etc/hosts", []byte(hosts.String()), 0644); err != nil {
		t.Fatal(err)
	}
	run := func(slot, args string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "tailscale", strings.Fields("--slot="+slot+" "+args)...)
		cmd.Stdin = never
		out, err := cmd.Output() // On stderr, it finds that this tailscaled has another version.
		if err != nil {
			t.Errorf("--slot=%s %s: %v\n%s%s", slot, args, err, out, err.(*exec.ExitError).Stderr)
		}
		return string(out)
	}
	lines := func(ips ...netip.Addr) string {
		return fmt.Sprintln(ips[0]) + fmt.Sprintln(ips[1])
	}

	if got, want := run("0", "ip"), lines(n.self4, n.self6); got != want {
		t.Errorf("slot 0's addresses are\n%s\nwant\n%s", got, want)
	}
	if got, want := run("1", "ip"), lines(host(n.self4), host(n.self6)); got != want {
		t.Errorf("slot 1's addresses are\n%s\nwant\n%s", got, want)
	}
	for _, ip := range strings.Fields(run("1", "ip")) {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, "7020"))
		if err != nil {
			t.Errorf("a service can't use the address of this host: %v", err)
			continue
		}
		defer ln.Close()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Errorf("this host doesn't reach its own service: %v", err)
			continue
		}
		c.Close()
	}
	if got, want := run("1", "ip workpeer"), lines(host(n.peer4), host(n.peer6)); got != want {
		t.Errorf("workpeer's addresses are\n%s\nwant\n%s", got, want)
	}

	for _, args := range []string{"status", "status --json", "file cp --targets", "dns status --all", "lock status"} {
		out := run("1", args)
		if strings.Contains(out, "100.64.") || strings.Contains(out, "fd7a:115c:a1e0:") {
			t.Errorf("--slot=1 %s has addresses of the main tailnet:\n%s", args, out)
		}
	}
	run("1", "wait --timeout=5s") // for an interface with the address

	for _, tt := range []struct{ peer, self netip.Addr }{{n.peer4, n.self4}, {n.peer6, n.self6}} {
		answer := "work " + tt.self.String()
		if got, err := ask(t, nil, "tcp", host(tt.peer), 5*time.Second); got != answer {
			t.Errorf("%v answers %q, %v; want %q", host(tt.peer), got, err, answer)
		}
		for _, ip := range []netip.Addr{host(tt.peer), tt.peer} {
			both := lines(host(n.peer4), host(n.peer6))
			if got := run("1", "ip "+ip.String()); got != both {
				t.Errorf("the device with %v has the addresses\n%s\nwant\n%s", ip, got, both)
			}
			if got, want := run("1", "ping --c=1 "+ip.String()), "pong from workpeer ("+host(n.peer4).String(); !strings.HasPrefix(got, want) {
				t.Errorf("ping %v printed %q; want %q", ip, got, want)
			}
			if got, want := run("1", "whois "+ip.String()), fmt.Sprintf("[%v/32 %v/128]", host(n.peer4), host(n.peer6)); !strings.Contains(got, want) {
				t.Errorf("whois %v printed %q; want %q", ip, got, want)
			}
			if got := run("1", fmt.Sprintf("nc %v %d", ip, whoPort)); got != answer {
				t.Errorf("nc %v printed %q; want %q", ip, got, answer)
			}

			out := run("1", "ping --peerapi "+ip.String())
			req, err := http.NewRequest("GET", regexp.MustCompile(`http://\S+`).FindString(out), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = net.JoinHostPort(n.peer4.String(), req.URL.Port()) // The peer insists on its own address.
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("PeerAPI at %v, which ping prints as %q: %v", ip, out, err)
				continue
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if !strings.Contains(string(body), "This is my Tailscale device") {
				t.Errorf("PeerAPI at %s answers %q; want a greeting", req.URL, body)
			}
		}

		// The device's name, too, becomes an address if the slot doesn't use the
		// tailnet's DNS settings.
		for _, dst := range []string{"workpeer", host(tt.peer).String(), tt.peer.String()} {
			args := strings.Split(strings.TrimSpace(run("1", "ssh me@"+dst)), "\n")
			if got, want := args[len(args)-1], "me@"+host(n.peer4).String(); got != want {
				t.Errorf("tailscale ssh %s runs ssh %s; want %s", dst, got, want)
			}
			_, proxy, ok := strings.Cut(strings.Join(args, "\n"), "\nProxyCommand ")
			proxy, _, _ = strings.Cut(proxy, "\n")
			if !ok {
				t.Fatalf("tailscale ssh runs ssh without a ProxyCommand: %q", args)
			}
			proxy = strings.NewReplacer("%h", host(tt.peer).String(), "%p", fmt.Sprint(whoPort)).Replace(proxy)
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", proxy)
			cmd.Stdin = never
			if out, err := cmd.Output(); string(out) != answer {
				t.Errorf("%s: %q, %v; want %q", proxy, out, err, answer)
			}
		}
	}

	for name := range workNames {
		if got := run("1", fmt.Sprintf("nc %s %d", name, whoPort)); !strings.HasPrefix(got, "work ") {
			t.Errorf("--slot=1 nc %s printed %q; want an answer from workpeer", name, got)
		}
	}
	for name, ip := range mainNames {
		nc := fmt.Sprintf("nc %s %d", name, whoPort)
		if got := run("0", nc); !strings.HasPrefix(got, "main ") {
			t.Errorf("--slot=0 %s printed %q; want an answer from mainpeer", nc, got)
		}
		cmd := exec.CommandContext(t.Context(), "tailscale", strings.Fields("--slot=1 "+nc)...)
		cmd.Stdin = never
		out, err := cmd.CombinedOutput()
		if want := fmt.Sprintf("%q is in the main tailnet on this host, not in slot 1", name); err == nil || !strings.Contains(string(out), want) {
			t.Errorf("--slot=1 %s: %v, %s; want %s", nc, err, out, want)
		}

		if got := run("0", "ping --c=1 "+name); !strings.HasPrefix(got, "pong from mainpeer ") {
			t.Errorf("--slot=0 ping %s printed %q; want an answer from mainpeer", name, got)
		}
		for _, args := range []string{"ping --c=1 " + name, "ip " + name, "file cp /etc/hosts " + name + ":"} {
			out, err := exec.CommandContext(t.Context(), "tailscale", strings.Fields("--slot=1 "+args)...).CombinedOutput()
			if err == nil || strings.Contains(string(out), "workpeer") {
				t.Errorf("--slot=1 %s takes a name of the main tailnet's: %v, %s", args, err, out)
			}
			if want := ip.String() + " is in the main tailnet on this host"; strings.HasPrefix(args, "ping") && !strings.Contains(string(out), want) {
				t.Errorf("--slot=1 %s printed %s; want %s", args, out, want)
			}
		}
	}

	out, err := exec.CommandContext(t.Context(), "tailscale", "--slot=1", "nc", n.peer4.String(), "1").CombinedOutput()
	if err == nil || !strings.Contains(string(out), host(n.peer4).String()) || strings.Contains(string(out), n.peer4.String()) {
		t.Errorf("nc to a closed port: %v, %s\nwant an error about %v", err, out, host(n.peer4))
	}
}
