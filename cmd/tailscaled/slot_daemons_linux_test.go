// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// wanAddr is the address of a private host where the control servers of its
// tailnets are, and their DERP server.
const wanAddr = "198.51.100.1"

// testTailnet is a tailnet that only exists on a private host's network.
type testTailnet struct {
	control *testcontrol.Server
	name    string
}

func newTestTailnet(t *testing.T, name string, derp *tailcfg.DERPMap) *testTailnet {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(wanAddr, "0"))
	if err != nil {
		t.Fatal(err)
	}
	control := &testcontrol.Server{
		Logf:            logger.Discard,
		DERPMap:         derp,
		MagicDNSDomain:  name + ".test",
		ExplicitBaseURL: "http://" + ln.Addr().String(),
		AllOnline:       true,
	}
	srv := httptest.NewUnstartedServer(control)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return &testTailnet{control, name}
}

// runDERP runs a DERP server at wanAddr.
func runDERP(t *testing.T) *tailcfg.DERPMap {
	t.Helper()
	dm := integration.RunDERPAndSTUN(t, logger.Discard, wanAddr)
	// Extra slots check its certificate.
	n := dm.Regions[1].Nodes[0]
	conn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", wanAddr, n.DERPPort), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	n.InsecureForTests = false
	n.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw))
	return dm
}

// testDaemon is a running tailscaled.
type testDaemon struct {
	*local.Client
	name    string
	logFile string
}

// startDaemon runs tailscaled with the given flags, on the host that on runs a
// function on.
func startDaemon(t *testing.T, on func(func()), name, flags, socket string) *testDaemon {
	t.Helper()
	// The test ends the daemon by itself, rather than with a context, because
	// t.Context is done before cleanup functions run.
	c := tailscaled(t, flags)
	cmd := &exec.Cmd{Path: c.Path, Args: c.Args, Env: c.Env, SysProcAttr: c.SysProcAttr}
	log, err := os.CreateTemp("/run", "log")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	started, stopped := make(chan error), make(chan struct{})
	go func() {
		// The kernel kills the daemon when the thread that started it ends.
		runtime.LockOSThread()
		on(func() {
			started <- cmd.Start()
			<-stopped
		})
	}()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	d := &testDaemon{&local.Client{Socket: socket, UseSocketOnly: true}, name, log.Name()}
	t.Cleanup(func() {
		defer close(stopped)
		cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if t.Failed() {
			t.Logf("%s's output:\n%s", name, d.log(t))
		}
	})
	if err := tstest.WaitFor(20*time.Second, func() error {
		_, err := d.StatusWithoutPeers(t.Context())
		return err
	}); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return d
}

func (d *testDaemon) log(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(d.logFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// startLogin makes the daemon join a tailnet, with settings that edit may change.
func (d *testDaemon) startLogin(t *testing.T, tn *testTailnet, edit func(*ipn.Prefs)) {
	t.Helper()
	prefs := ipn.NewPrefs()
	prefs.ControlURL = tn.control.BaseURL() // Without it, this would be Tailscale's own.
	prefs.Hostname = d.name
	prefs.WantRunning = true
	prefs.CorpDNS = false
	prefs.RouteAll = true
	if edit != nil {
		edit(prefs)
	}
	if err := d.Start(t.Context(), ipn.Options{UpdatePrefs: prefs}); err != nil {
		t.Fatalf("%s: %v", d.name, err)
	}
	if err := d.StartLoginInteractive(t.Context()); err != nil {
		t.Fatalf("%s: %v", d.name, err)
	}
}

// login joins a tailnet, and waits until that has worked.
func (d *testDaemon) login(t *testing.T, tn *testTailnet, edit func(*ipn.Prefs)) {
	t.Helper()
	d.startLogin(t, tn, edit)
	if err := tstest.WaitFor(20*time.Second, func() error {
		st, err := d.StatusWithoutPeers(t.Context())
		if err == nil && st.BackendState != "Running" {
			err = fmt.Errorf("state is %s", st.BackendState)
		}
		return err
	}); err != nil {
		t.Fatalf("%s: %v", d.name, err)
	}
}

// addWAN gives a private host a network, on which it is wanAddr too.
func addWAN(t *testing.T) {
	t.Helper()
	ip(t, `
		link add eth0 type dummy
		addr add 192.0.2.1/24 dev eth0
		link set eth0 up
		route add default via 192.0.2.254
		addr add `+wanAddr+`/32 dev lo`)
}

func onThisHost(f func()) { f() }

// TestSlotPolicyFile checks that an extra slot obeys its own policy file and not
// slot 0's. An auth key in there would give the control server of the slot's
// tailnet a way into the main one.
func TestSlotPolicyFile(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	addWAN(t)
	const key = "tskey-auth-from-slot0"
	tn := newTestTailnet(t, "work", runDERP(t))
	tn.control.RequireAuthKey = key
	writePolicy := func(dir string) {
		t.Helper()
		if err := errors.Join(os.Mkdir(dir, 0755), os.WriteFile(dir+"/syspolicy.json", []byte(`{"AuthKey": "`+key+`"}`), 0644)); err != nil {
			t.Fatal(err)
		}
	}
	const flags = "--slot=1 --tun=userspace-networking --port=0"

	writePolicy("/etc/tailscale")
	t.Run("slot0s", func(t *testing.T) {
		d := startDaemon(t, onThisHost, "slot1", flags, "/run/tailscale-1/tailscaled.sock")
		d.startLogin(t, tn, nil)
		if err := tstest.WaitFor(20*time.Second, func() error {
			if n := tn.control.NumNodes(); n > 0 {
				return nil
			}
			if !strings.Contains(d.log(t), "invalid authkey") {
				return errors.New("the control server hasn't refused the slot yet")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if n := tn.control.NumNodes(); n > 0 {
			t.Error("slot 1 joined its tailnet with the auth key in slot 0's policy")
		}
	})

	writePolicy("/etc/tailscale-1")
	t.Run("own", func(t *testing.T) {
		d := startDaemon(t, onThisHost, "slot1", flags, "/run/tailscale-1/tailscaled.sock")
		d.login(t, tn, nil)
	})
}
