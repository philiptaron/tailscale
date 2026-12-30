// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// wanAddr is the address of a private host where the control servers of its
// tailnets are, and their DERP server. All hosts on its network reach it.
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
		// This gives a peer more rights on this host.
		AllNodesSameUser: true,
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
	const flags = "--slot=1 --port=0"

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

// daemonNet is a private host that is in two tailnets, with a peer in each. The
// peers have the same addresses, and so does this host in both.
type daemonNet struct {
	main, work         *testTailnet
	slot0, slot1       *testDaemon
	mainPeer, workPeer *testDaemon
	mainHost, workHost *otherHost
	lan                *otherHost
	hits               whoServers
	self4, peer4       netip.Addr
	self6, peer6       netip.Addr
}

func newDaemonNet(t *testing.T) *daemonNet {
	t.Helper()
	n := &daemonNet{mainHost: newOtherHost(t), workHost: newOtherHost(t), lan: newOtherHost(t)}
	sysctl(t, "ipv4/ip_forward", "1")
	sysctl(t, "ipv6/conf/all/forwarding", "1")
	ip(t, "addr add "+wanAddr+"/32 dev lo")
	for i, h := range []*otherHost{n.mainHost, n.workHost, n.lan} {
		net4, net6 := fmt.Sprintf("192.0.2.%d", 4*i), fmt.Sprintf("2001:db8:%d::", i)
		if h == n.lan {
			net4, net6 = "10.1.0.0", "fd00:1::"
		}
		self4, self6 := netip.MustParseAddr(net4).Next(), netip.MustParseAddr(net6).Next()
		ip(t, fmt.Sprintf(`
			link add wan%[1]d type veth peer name eth0 netns %[2]s
			addr add %[3]s/30 dev wan%[1]d
			-6 addr add %[4]s/64 dev wan%[1]d nodad
			link set wan%[1]d up`, i, h.netns, self4, self6))
		h.do(func() {
			ip(t, fmt.Sprintf(`
				addr add %s/30 dev eth0
				-6 addr add %s/64 dev eth0 nodad
				link set eth0 up
				route add default via %s
				-6 route add default via %s`, self4.Next(), self6.Next(), self4, self6))
		})
	}

	// Without a default route, tailscaled reconnects at any change.
	ip(t, "route add default via 192.0.2.2\n -6 route add default via 2001:db8:0::2")

	derp := runDERP(t)
	n.main, n.work = newTestTailnet(t, "main", derp), newTestTailnet(t, "work", derp)
	n.slot0 = startDaemon(t, onThisHost, "slot0", "--port=0", "/run/tailscale/tailscaled.sock")
	n.slot1 = startDaemon(t, onThisHost, "slot1", "--port=0 --slot=1", "/run/tailscale-1/tailscaled.sock")
	n.mainPeer = startDaemon(t, n.mainHost.do, "mainpeer", "--port=0 --statedir=/var/lib/mainpeer --socket=/run/mainpeer.sock", "/run/mainpeer.sock")
	n.workPeer = startDaemon(t, n.workHost.do, "workpeer", "--port=0 --statedir=/var/lib/workpeer --socket=/run/workpeer.sock", "/run/workpeer.sock")
	// A test control server gives out addresses in order.
	n.slot0.login(t, n.main, nil)
	n.slot1.login(t, n.work, nil)
	n.mainPeer.login(t, n.main, nil)
	n.workPeer.login(t, n.work, nil)
	n.self4, n.self6 = n.slot0.addrs(t)
	n.peer4, n.peer6 = n.mainPeer.addrs(t)
	if self4, self6 := n.slot1.addrs(t); self4 != n.self4 || self6 != n.self6 {
		t.Fatalf("this host is %v and %v in one tailnet, and %v and %v in the other; the test needs the same", n.self4, n.self6, self4, self6)
	}
	n.hits = newWhoServers(t, map[string]*otherHost{"main": n.mainHost, "work": n.workHost, "lan": n.lan, "host": nil})
	return n
}

// addrs returns the daemon's addresses in its tailnet.
func (d *testDaemon) addrs(t *testing.T) (ip4, ip6 netip.Addr) {
	t.Helper()
	st, err := d.StatusWithoutPeers(t.Context())
	if err != nil || len(st.TailscaleIPs) != 2 {
		t.Fatalf("%s: status %+v, %v", d.name, st, err)
	}
	return st.TailscaleIPs[0], st.TailscaleIPs[1]
}

// ask is like the function, but tailscaled makes the connection, as it does for its
// own ones.
func (d *testDaemon) ask(t *testing.T, network string, dst netip.Addr, timeout time.Duration) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	c, err := d.UserDial(ctx, network, dst.String(), whoPort)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if network == "udp" {
		c.Write([]byte("who?"))
	}
	buf := make([]byte, 100)
	size, err := c.Read(buf)
	return string(buf[:size]), err
}

// TestSlotDaemons runs tailscaled for two tailnets on one host.
func TestSlotDaemons(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newDaemonNet(t)
	host := tsaddr.Slot(1).ToHost
	for _, tt := range []struct {
		peer, self netip.Addr
	}{{n.peer4, n.self4}, {n.peer6, n.self6}} {
		for _, network := range []string{"tcp", "udp"} {
			for dst, want := range map[netip.Addr]string{tt.peer: "main ", host(tt.peer): "work "} {
				if got, err := ask(t, nil, network, dst, 5*time.Second); got != want+tt.self.String() {
					t.Errorf("%s to %v: got %q, %v; want %q", network, dst, got, err, want+tt.self.String())
				}
			}
			// Tailscaled's own connections.
			for _, dst := range []netip.Addr{tt.peer, host(tt.peer)} {
				if got, err := n.slot1.ask(t, network, dst, 5*time.Second); got != "work "+tt.self.String() {
					t.Errorf("slot 1's %s to %v: got %q, %v; want %q", network, dst, got, err, "work "+tt.self.String())
				}
			}
			if got, err := n.slot0.ask(t, network, tt.peer, 5*time.Second); got != "main "+tt.self.String() {
				t.Errorf("slot 0's %s to %v: got %q, %v; want %q", network, tt.peer, got, err, "main "+tt.self.String())
			}
			// The work tailnet's peer can't start a connection.
			before := n.hits["host"].Load()
			if got, err := ask(t, n.workHost, network, tt.self, 300*time.Millisecond); err == nil || n.hits["host"].Load() != before {
				t.Errorf("%s from the work tailnet got through: %q", network, got)
			}
			if got, err := ask(t, n.mainHost, network, tt.self, 5*time.Second); err != nil {
				t.Errorf("%s from the main tailnet: %q, %v", network, got, err)
			}
		}
	}

	// This host's DNS server answers the main tailnet's peers, but not others.
	for _, tt := range []struct {
		peer    *testDaemon
		host    *otherHost
		refused bool
	}{{n.mainPeer, n.mainHost, false}, {n.workPeer, n.workHost, true}} {
		st, err := tt.peer.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, self := range st.Peer {
			for _, url := range self.PeerAPIURL {
				req, err := http.NewRequest("GET", url+"/dns-query?q=example.com.", nil)
				if err != nil {
					t.Fatal(err)
				}
				var c net.Conn
				tt.host.do(func() { c, err = net.DialTimeout("tcp", req.URL.Host, 5*time.Second) })
				if err != nil {
					t.Errorf("%s can't ask %s: %v", tt.peer.name, url, err)
					continue
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				req.Write(c)
				res, err := http.ReadResponse(bufio.NewReader(c), req)
				if err != nil {
					t.Errorf("%s asks %s: %v", tt.peer.name, url, err)
					continue
				}
				if got := res.StatusCode == http.StatusForbidden; got != tt.refused {
					t.Errorf("%s asks %s: the status is %s; want refused: %v", tt.peer.name, url, res.Status, tt.refused)
				}
			}
			if len(self.PeerAPIURL) == 0 {
				t.Errorf("%s doesn't know how to ask %s", tt.peer.name, self.HostName)
			}
		}
	}

	// Addresses on the LAN are not the work tailnet's business, and the other
	// way around.
	for _, dst := range []string{"10.1.0.2", "fd00:1::2", "127.0.0.1", "::1"} {
		for _, network := range []string{"tcp", "udp"} {
			before := n.hits["lan"].Load() + n.hits["host"].Load()
			got, err := n.slot1.ask(t, network, netip.MustParseAddr(dst), time.Second)
			if err == nil || n.hits["lan"].Load()+n.hits["host"].Load() != before {
				t.Errorf("slot 1's %s to %s got through: %q", network, dst, got)
			}
		}
	}

	// An address in the tailnet doesn't lead to the services that listen on this
	// host, even for tailscaled itself.
	for _, dst := range []netip.Addr{n.self4, n.self6, host(n.self4), host(n.self6)} {
		for _, network := range []string{"tcp", "udp"} {
			before := n.hits["host"].Load()
			got, err := n.slot1.ask(t, network, dst, time.Second)
			if err == nil || n.hits["host"].Load() != before {
				t.Errorf("slot 1's %s to its own address %s got through: %q", network, dst, got)
			}
		}
	}

	// But "tailscale serve" and Tailscale SSH work.
	const servePort, sshPort = 7010, 22
	if err := n.slot1.SetServeConfig(t.Context(), &ipn.ServeConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{servePort: {TCPForward: fmt.Sprintf("127.0.0.1:%d", whoPort)}},
	}); err != nil {
		t.Fatal(err)
	}
	n.work.control.SetSSHPolicy(new(tailcfg.SSHPolicy))
	if err := tstest.WaitFor(5*time.Second, func() error { // until the slot has the policy
		_, err := n.slot1.EditPrefs(t.Context(), &ipn.MaskedPrefs{Prefs: ipn.Prefs{RunSSH: true}, RunSSHSet: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []netip.Addr{n.self4, n.self6} {
		for port, want := range map[uint16]string{servePort: "host 127.0.0.1", sshPort: "SSH-2.0-Tailscale"} {
			if err := tstest.WaitFor(5*time.Second, func() error {
				var c net.Conn
				var err error
				n.workHost.do(func() { c, err = net.DialTimeout("tcp", netip.AddrPortFrom(dst, port).String(), time.Second) })
				if err != nil {
					return err
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 100)
				size, err := c.Read(buf)
				if got := string(buf[:size]); !strings.HasPrefix(got, want) {
					return fmt.Errorf("got %q, %w; want %q", got, err, want)
				}
				return nil
			}); err != nil {
				t.Errorf("from the work tailnet to port %d: %v", port, err)
			}
		}
	}
}

// TestSlotIgnoresSettings checks that an extra slot neither uses an exit node nor
// forwards traffic from its tailnet, even if it is told to. The command line
// refuses such settings, but the LocalAPI doesn't.
func TestSlotIgnoresSettings(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newDaemonNet(t)
	status := func(d *testDaemon) *ipnstate.PeerStatus {
		st, err := d.StatusWithoutPeers(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return st.Self
	}
	lan := []netip.Addr{netip.MustParseAddr("10.1.0.2"), netip.MustParseAddr("fd00:1::2")}
	routes := prefixes("10.1.0.0/30", "fd00:1::/64")
	via, err := tsaddr.MapVia(7, routes[0])
	if err != nil {
		t.Fatal(err)
	}
	routes = append(routes, via)
	lan = append(lan, via.Addr().Next().Next()) // also 10.1.0.2

	exitRoutes := prefixes("0.0.0.0/0", "::/0", "192.168.0.0/16", "203.0.113.0/24", "fd05::/32", "2001:db8:5::/48")
	subnetHosts := []string{"192.168.1.1", "203.0.113.5", "fd05::1", "2001:db8:5::1"}
	n.workHost.do(func() {
		for _, addr := range subnetHosts {
			ip(t, "addr add "+addr+" dev lo")
		}
	})
	if _, err := n.workPeer.EditPrefs(t.Context(), &ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{AdvertiseRoutes: exitRoutes},
		AdvertiseRoutesSet: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.slot1.EditPrefs(t.Context(), &ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{AdvertiseRoutes: routes, ExitNodeID: status(n.workPeer).ID},
		AdvertiseRoutesSet: true,
		ExitNodeIDSet:      true,
	}); err != nil {
		t.Fatal(err)
	}
	n.work.control.SetSubnetRoutes(status(n.workPeer).PublicKey, exitRoutes)
	n.work.control.SetSubnetRoutes(status(n.slot1).PublicKey, routes)

	routeTo := func(dst string) string { return ip(t, "route get "+dst) }
	if err := tstest.WaitFor(10*time.Second, func() error {
		for _, dst := range subnetHosts {
			if got := routeTo(dst); !strings.Contains(got, " dev tailscale1 ") {
				return fmt.Errorf("the slot doesn't have its new route: %s", got)
			}
		}
		var got string
		n.workHost.do(func() { got = ip(t, "route get "+lan[2].String()) })
		if !strings.Contains(got, " dev tailscale0 ") {
			return fmt.Errorf("the peer doesn't use this host as a router: %s", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, dst := range subnetHosts {
		dst := netip.MustParseAddr(dst)
		want := "work " + n.self4.String()
		if dst.Is6() {
			want = "work " + n.self6.String()
		}
		if got, err := ask(t, nil, "tcp", dst, 5*time.Second); got != want {
			t.Errorf("to %v: got %q, %v; want %q", dst, got, err, want)
		}
		if got, err := n.slot1.ask(t, "tcp", dst, 5*time.Second); got != want {
			t.Errorf("slot 1 to %v: got %q, %v; want %q", dst, got, err, want)
		}
	}
	for _, dst := range []string{"8.8.8.8", "2001:4860:4860::8888", "10.1.0.2", "fd00:1::2"} {
		if got := routeTo(dst); strings.Contains(got, "tailscale1") {
			t.Errorf("the slot takes traffic to %s: %s", dst, got)
		}
	}
	if st, err := n.slot1.StatusWithoutPeers(t.Context()); err != nil || !strings.Contains(strings.Join(st.Health, "\n"), "0.0.0.0/0 (only the main tailnet can use an exit node)") {
		t.Errorf("status doesn't say that the slot ignores the exit node: %+v, %v", st, err)
	}
	for _, dst := range lan {
		for _, network := range []string{"tcp", "udp"} {
			before := n.hits["lan"].Load()
			got, err := ask(t, n.workHost, network, dst, 500*time.Millisecond)
			if err == nil || n.hits["lan"].Load() != before {
				t.Errorf("%s from the work tailnet to %v on the LAN got through: %q", network, dst, got)
			}
		}
	}
	// It still works.
	host := tsaddr.Slot(1).ToHost(n.peer4)
	if got, err := ask(t, nil, "tcp", host, 5*time.Second); got != "work "+n.self4.String() {
		t.Errorf("to %v: got %q, %v", host, got, err)
	}
}
