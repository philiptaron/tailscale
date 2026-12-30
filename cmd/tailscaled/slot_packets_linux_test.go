// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/net/tstun"
	"tailscale.com/tsconst"
	"tailscale.com/wgengine/router"
)

// slotNet is a private host with the devices around it:
//
//   - work, a peer in slot 1's tailnet, which has a route to the host far
//   - main, a peer in the main tailnet, at the same address as work
//   - lan, a machine for which the host is the router
//   - container, whose traffic the host sends with its own address
//
// Nothing here encrypts. A test copies packets between the slot's device and
// work's, as the WireGuard device would.
type slotNet struct {
	router                     *slotRouter
	work, far, main, lan, cont *otherHost
	workTUN                    tun.Device
}

// slotNetAddrs are the addresses of one IP version in a slotNet.
type slotNetAddrs struct {
	name              string
	self, peer        netip.Addr // in both tailnets
	peerOnHost        netip.Addr
	far, lan, lanHost netip.Addr
	cont, contHost    netip.Addr
}

var slotNetAddresses = []slotNetAddrs{
	{
		name:       "IPv4",
		self:       netip.MustParseAddr("100.64.1.1"),
		peer:       netip.MustParseAddr("100.64.1.2"),
		peerOnHost: netip.MustParseAddr("240.0.1.2"),
		far:        netip.MustParseAddr("10.50.0.2"),
		lan:        netip.MustParseAddr("10.1.0.2"),
		lanHost:    netip.MustParseAddr("10.1.0.1"),
		cont:       netip.MustParseAddr("10.2.0.2"),
		contHost:   netip.MustParseAddr("10.2.0.1"),
	},
	{
		name:       "IPv6",
		self:       netip.MustParseAddr("fd7a:115c:a1e0::1:1"),
		peer:       netip.MustParseAddr("fd7a:115c:a1e0::1:2"),
		peerOnHost: netip.MustParseAddr("fd7a:115c:a201::1:2"),
		far:        netip.MustParseAddr("fd00:50::2"),
		lan:        netip.MustParseAddr("fd00:1::2"),
		lanHost:    netip.MustParseAddr("fd00:1::1"),
		cont:       netip.MustParseAddr("fd00:2::2"),
		contHost:   netip.MustParseAddr("fd00:2::1"),
	},
}

func newSlotNet(t *testing.T) *slotNet {
	t.Helper()
	n := &slotNet{
		work: newOtherHost(t),
		far:  newOtherHost(t),
		main: newOtherHost(t),
		lan:  newOtherHost(t),
		cont: newOtherHost(t),
	}
	// Addresses and routes that a test needs right away can't wait for the
	// kernel to check that nobody else has them.
	for _, h := range []*otherHost{nil, n.work, n.far, n.main, n.lan, n.cont} {
		setup := func() {
			sysctl(t, "ipv6/conf/default/accept_dad", "0")
			sysctl(t, "ipv6/conf/all/forwarding", "1")
			sysctl(t, "ipv4/ip_forward", "1")
		}
		if h == nil {
			setup()
		} else {
			h.do(setup)
		}
	}

	link := func(name string, h *otherHost) {
		ip(t, fmt.Sprintf(`
			link add %s type veth peer name eth0 netns %s
			link set %s up`, name, h.netns, name))
		h.do(func() { ip(t, "link set eth0 up") })
	}
	link("lan0", n.lan)
	link("cont0", n.cont)
	link("tailscale0", n.main) // Only its name matters.
	n.work.do(func() { link("far0", n.far) })
	ip(t, `
		addr add 10.1.0.1/16 dev lan0
		addr add 10.2.0.1/16 dev cont0
		addr add 100.64.1.1/32 dev tailscale0
		route add 100.64.1.2 dev tailscale0
		-6 addr add fd00:1::1/64 dev lan0 nodad
		-6 addr add fd00:2::1/64 dev cont0 nodad
		-6 addr add fd7a:115c:a1e0::1:1/128 dev tailscale0 nodad
		-6 route add fd7a:115c:a1e0::1:2 dev tailscale0`)
	n.lan.do(func() {
		ip(t, `
			addr add 10.1.0.2/16 dev eth0
			route add default via 10.1.0.1
			route add 240.0.0.0/10 via 10.1.0.1
			-6 addr add fd00:1::2/64 dev eth0 nodad
			-6 route add default via fd00:1::1`)
	})
	n.cont.do(func() {
		ip(t, `
			addr add 10.2.0.2/16 dev eth0
			route add default via 10.2.0.1
			-6 addr add fd00:2::2/64 dev eth0 nodad
			-6 route add default via fd00:2::1`)
	})
	n.main.do(func() {
		ip(t, `
			addr add 100.64.1.2/32 dev eth0
			route add 100.64.1.1 dev eth0
			route add default via 100.64.1.1
			-6 addr add fd7a:115c:a1e0::1:2/128 dev eth0 nodad
			-6 route add fd7a:115c:a1e0::1:1 dev eth0
			-6 route add default via fd7a:115c:a1e0::1:1`)
	})

	dev := tstun.NewSlotDevice(t.Logf, 1, newTestTUN(t, "tailscale1"))
	n.router = newTestSlotRouterFor(t, 1, dev)
	n.work.do(func() {
		n.workTUN = newTestTUN(t, "tailscale0")
		ip(t, `
			link set tailscale0 up
			addr add 100.64.1.2/32 dev tailscale0
			route add 100.64.0.0/10 dev tailscale0
			addr add 10.50.0.1/24 dev far0
			-6 addr add fd7a:115c:a1e0::1:2/128 dev tailscale0 nodad
			-6 route add fd7a:115c:a1e0::/48 dev tailscale0
			-6 addr add fd00:50::1/64 dev far0 nodad`)
	})
	n.far.do(func() {
		ip(t, `
			addr add 10.50.0.2/24 dev eth0
			route add default via 10.50.0.1
			-6 addr add fd00:50::2/64 dev eth0 nodad
			-6 route add default via fd00:50::1`)
	})
	copyPackets(t, dev, n.workTUN)
	copyPackets(t, n.workTUN, dev)

	if err := n.router.Up(); err != nil {
		t.Fatal(err)
	}
	if err := n.router.Set(&router.Config{
		LocalAddrs: prefixes("100.64.1.1/32", "fd7a:115c:a1e0::1:1/128"),
		Routes:     prefixes("100.64.1.2/32", "fd7a:115c:a1e0::1:2/128", "10.0.0.0/8", "fd00::/16"),
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// copyPackets writes what it reads from one device to another, until the test
// ends.
func copyPackets(t *testing.T, from, to tun.Device) {
	const headroom = 64
	for i, q := range tun.QueuesOf(from) {
		write := tun.WriteToOf(to)
		go func() {
			slab := make([]byte, 1<<20)
			packets := make([]tun.ReadPacket, from.BatchSize())
			for {
				n, err := q.Read(slab, packets)
				var bufs [][]byte
				for _, p := range packets[:n] {
					bufs = append(bufs, append(make([]byte, headroom, headroom+(64<<10)), slab[p.Offset:][:p.Size]...))
				}
				if len(bufs) > 0 {
					if _, err := write(i, bufs, headroom); err != nil && !errors.Is(err, os.ErrClosed) {
						t.Logf("writing packets: %v", err)
					}
				}
				if errors.Is(err, os.ErrClosed) {
					return
				}
				if err != nil && !errors.Is(err, tun.ErrTooManySegments) {
					return
				}
			}
		}()
	}
}

// natFrom makes the host send the traffic from some interfaces with its own
// address, as container engines and exit nodes do.
func natFrom(t *testing.T, ifNames ...string) {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "nat"})
	chain := conn.AddChain(&nftables.Chain{
		Name: "postrouting", Table: table, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource,
	})
	for _, name := range ifNames {
		b := make([]byte, unix.IFNAMSIZ)
		copy(b, name)
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: b},
			&expr.Masq{},
		}})
	}
	if err := conn.Flush(); err != nil {
		t.Skipf("this kernel can't do NAT here: %v", err)
	}
}

// on runs f on h, or on the private host itself if h is nil.
func on(h *otherHost, f func()) {
	if h == nil {
		f()
	} else {
		h.do(f)
	}
}

const (
	whoPort  = 7000 // answers who was asked by whom
	bulkPort = 7001 // reads all, and returns as much and a checksum
	gsoPort  = 7002 // returns datagrams in batches
)

// whoServers answer on some hosts, and count what gets there.
type whoServers map[string]*atomic.Int32

func newWhoServers(t *testing.T, hosts map[string]*otherHost) whoServers {
	t.Helper()
	ret := whoServers{}
	for name, h := range hosts {
		hits := new(atomic.Int32)
		ret[name] = hits
		answer := func(from net.Addr) []byte {
			hits.Add(1)
			ap := netip.MustParseAddrPort(from.String())
			return []byte(name + " " + ap.Addr().Unmap().String())
		}
		on(h, func() {
			ln, err := net.Listen("tcp", ":"+strconv.Itoa(whoPort))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					c.Write(answer(c.RemoteAddr()))
					c.Close()
				}
			}()
			pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(whoPort))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pc.Close() })
			go func() {
				var buf [100]byte
				for {
					_, from, err := pc.ReadFrom(buf[:])
					if errors.Is(err, net.ErrClosed) {
						return
					}
					if err == nil {
						pc.WriteTo(answer(from), from)
					}
				}
			}()
		})
	}
	return ret
}

// ask returns the answer that from gets from the server at dst.
func ask(t *testing.T, from *otherHost, network string, dst netip.Addr, timeout time.Duration) (answer string, err error) {
	t.Helper()
	return askMarked(t, from, network, dst, timeout, 0)
}

// askMarked is like ask, with a mark on the packets.
func askMarked(t *testing.T, from *otherHost, network string, dst netip.Addr, timeout time.Duration, mark int) (answer string, err error) {
	t.Helper()
	dialer := net.Dialer{Timeout: timeout, Control: func(_, _ string, c syscall.RawConn) error {
		var markErr error
		err := c.Control(func(fd uintptr) { markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) })
		return errors.Join(err, markErr)
	}}
	on(from, func() {
		var c net.Conn
		if c, err = dialer.Dial(network, netip.AddrPortFrom(dst, whoPort).String()); err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(timeout))
		if network == "udp" {
			c.Write([]byte("who?"))
		}
		var buf [100]byte
		var n int
		n, err = c.Read(buf[:])
		answer = string(buf[:n])
	})
	return answer, err
}

func forSlotNetAddrs(t *testing.T, f func(t *testing.T, a slotNetAddrs)) {
	for _, a := range slotNetAddresses {
		t.Run(a.name, func(t *testing.T) { f(t, a) })
	}
}

// TestSlotPackets checks where packets go between a host, two tailnets that use
// the same addresses, and the other networks that the host is on.
func TestSlotPackets(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	natFrom(t, "cont0", "tailscale0")
	hits := newWhoServers(t, map[string]*otherHost{
		"work": n.work, "far": n.far, "main": n.main, "lan": n.lan, "cont": n.cont, "host": nil,
	})
	n.work.do(func() {
		// As a peer that tries to use this host as a router would.
		ip(t, `
			route add 10.1.0.0/16 dev tailscale0
			route add 10.2.0.0/16 dev tailscale0
			-6 route add fd00:1::/64 dev tailscale0
			-6 route add fd00:2::/64 dev tailscale0`)
	})
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		for _, tt := range []struct {
			from *otherHost // nil for the host itself
			dst  netip.Addr
			want string
		}{
			{nil, a.peerOnHost, "work " + a.self.String()},
			{nil, a.far, "far " + a.self.String()},
			{nil, a.peer, "main " + a.self.String()},
			{nil, a.lan, "lan " + a.lanHost.String()},
			{nil, a.cont, "cont " + a.contHost.String()},
			{n.cont, a.peerOnHost, "work " + a.self.String()},
			{n.cont, a.far, "far " + a.self.String()},
			{n.cont, a.lan, "lan " + a.lanHost.String()},
			{n.lan, a.lanHost, "host " + a.lan.String()},
			{n.lan, a.cont, "cont " + a.lan.String()},
			{n.main, a.self, "host " + a.peer.String()},
		} {
			for _, network := range []string{"tcp", "udp"} {
				if got, err := ask(t, tt.from, network, tt.dst, 2*time.Second); got != tt.want {
					t.Errorf("%s to %v: got %q, %v; want %q", network, tt.dst, got, err, tt.want)
				}
			}
		}

		for _, tt := range []struct {
			what string
			from *otherHost
			dst  netip.Addr
			at   string // where it mustn't get
		}{
			{"LAN to tailnet", n.lan, a.peerOnHost, "work"},
			{"LAN to accepted route", n.lan, a.far, "far"},
			{"main tailnet to tailnet", n.main, a.peerOnHost, "work"},
			{"main tailnet to accepted route", n.main, a.far, "far"},
			{"tailnet to host", n.work, a.self, "host"},
			{"tailnet to host's LAN address", n.work, a.lanHost, "host"},
			{"tailnet to LAN", n.work, a.lan, "lan"},
			{"tailnet to container", n.work, a.cont, "cont"},
			{"accepted route to host", n.far, a.self, "host"},
		} {
			for _, network := range []string{"tcp", "udp"} {
				before := hits[tt.at].Load()
				if got, err := ask(t, tt.from, network, tt.dst, 200*time.Millisecond); err == nil {
					t.Errorf("%s, %s: got answer %q", tt.what, network, got)
				}
				if hits[tt.at].Load() != before {
					t.Errorf("%s, %s: got through", tt.what, network)
				}
			}
		}
	})
}

// TestSlotPortScan checks that a peer can't tell this host's open ports from its
// closed ones. A closed port has the kernel answer to segments that belong to no
// connection, and an open one doesn't.
func TestSlotPortScan(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	newWhoServers(t, map[string]*otherHost{"host": nil})
	const openPort, closedPort = whoPort, whoPort + 100
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		var c *net.IPConn
		n.work.do(func() {
			network := map[string]string{"IPv4": "ip4:tcp", "IPv6": "ip6:tcp"}[a.name]
			var err error
			if c, err = net.ListenIP(network, &net.IPAddr{IP: a.peer.AsSlice()}); err != nil {
				t.Fatal(err)
			}
		})
		defer c.Close()

		srcPort := uint16(20000)
		// answered reports whether the host answers a segment.
		answered := func(port uint16, flags header.TCPFlags) bool {
			srcPort++
			b := make([]byte, header.TCPMinimumSize)
			seg := header.TCP(b)
			seg.Encode(&header.TCPFields{
				SrcPort: srcPort, DstPort: port, SeqNum: 1, AckNum: 1,
				DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 1024,
			})
			sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber,
				tcpip.AddrFromSlice(a.peer.AsSlice()), tcpip.AddrFromSlice(a.self.AsSlice()), uint16(len(b)))
			seg.SetChecksum(^seg.CalculateChecksum(sum))
			if _, err := c.WriteTo(b, &net.IPAddr{IP: a.self.AsSlice()}); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			for {
				buf := make([]byte, 1500)
				size, _, err := c.ReadFrom(buf)
				if errors.Is(err, os.ErrDeadlineExceeded) {
					return false
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := header.TCP(buf[:size]); size >= header.TCPMinimumSize && got.SourcePort() == port && got.DestinationPort() == srcPort {
					return true
				}
			}
		}
		const fin, syn, psh, ack, urg = header.TCPFlagFin, header.TCPFlagSyn, header.TCPFlagPsh, header.TCPFlagAck, header.TCPFlagUrg
		for _, tt := range []struct {
			what  string
			flags header.TCPFlags
			want  bool
		}{
			{"SYN", syn, false},
			{"NULL", 0, false},
			{"FIN", fin, false},
			{"XMAS", fin | psh | urg, false},
			// The kernel resets these whether the port is open or not.
			{"ACK", ack, true},
			{"FIN+ACK", fin | ack, true},
			{"SYN+ACK", syn | ack, true},
		} {
			for what, port := range map[string]uint16{"open": openPort, "closed": closedPort} {
				if got := answered(port, tt.flags); got != tt.want {
					t.Errorf("%s to an %s port: answered %v; want %v", tt.what, what, got, tt.want)
				}
			}
		}
	})
}

// TestSlotOwnTraffic checks that tailscaled's own traffic, such as that to its
// control server, doesn't go into the tailnet, even if a peer has a route to the
// same address.
func TestSlotOwnTraffic(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	hits := newWhoServers(t, map[string]*otherHost{"far": n.far, "lan": n.lan})
	ip(t, `
		route add default via 10.1.0.2
		-6 route add default via fd00:1::2`)
	n.lan.do(func() {
		ip(t, `
			addr add 10.50.0.2/32 dev lo
			-6 addr add fd00:50::2/128 dev lo nodad`)
	})
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		for _, network := range []string{"tcp", "udp"} {
			if got, err := ask(t, nil, network, a.far, 2*time.Second); got != "far "+a.self.String() {
				t.Errorf("%s from the host: got %q, %v; want an answer from far", network, got, err)
			}
			lan, far := hits["lan"].Load(), hits["far"].Load()
			// The answer to a datagram may come from lan's other address.
			askMarked(t, nil, network, a.far, 200*time.Millisecond, tsconst.LinuxBypassMarkNum)
			if hits["lan"].Load() == lan || hits["far"].Load() != far {
				t.Errorf("%s from tailscaled didn't get to lan, or it got to far", network)
			}
		}
	})
}

// serveBulk answers each connection with as much data as it got, and the
// checksum of what it got.
func serveBulk(t *testing.T, h *otherHost) {
	t.Helper()
	on(h, func() {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(bulkPort))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					sum := sha256.New()
					size, err := io.Copy(sum, c)
					if err != nil {
						return
					}
					c.Write(sum.Sum(nil))
					io.CopyN(c, bulkData(), size)
				}()
			}
		}()
	})
}

// bulkData returns endless data that has no short period.
func bulkData() io.Reader { return rand.NewChaCha8([32]byte{1}) }

// sendBulk sends size bytes to dst and back.
func sendBulk(t *testing.T, from *otherHost, dst netip.Addr, size int64) error {
	t.Helper()
	const timeout = 20 * time.Second
	var c net.Conn
	var err error
	on(from, func() { c, err = net.DialTimeout("tcp", netip.AddrPortFrom(dst, bulkPort).String(), timeout) })
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))

	sum := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(c, sum), bulkData(), size); err != nil {
		return fmt.Errorf("sending: %w", err)
	}
	c.(*net.TCPConn).CloseWrite()
	got := make([]byte, sha256.Size)
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("waiting for the checksum: %w", err)
	}
	if !bytes.Equal(got, sum.Sum(nil)) {
		return errors.New("what arrived isn't what was sent")
	}
	sum.Reset()
	if n, err := io.Copy(sum, c); n != size || err != nil {
		return fmt.Errorf("receiving: got %d bytes, %v; want %d", n, err, size)
	}
	if !bytes.Equal(got, sum.Sum(nil)) {
		return errors.New("what came back isn't what was sent")
	}
	return nil
}

// deviceStats returns the number of packets that the private host sent to and got
// from the slot's device. The kernel counts a large segment as one packet.
func deviceStats(t *testing.T) (sent, received int64) {
	t.Helper()
	read := func(name string) int64 {
		b, err := os.ReadFile("/sys/class/net/tailscale1/statistics/" + name)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	return read("tx_packets"), read("rx_packets")
}

// TestSlotBulk checks large transfers. Those use offloads: the kernel hands
// over segments that are larger than a packet, with only part of the checksum
// filled in, and gets them back like that.
func TestSlotBulk(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	natFrom(t, "cont0")
	serveBulk(t, n.work)
	serveBulk(t, n.far)
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		const size = 64 << 20
		sent, received := deviceStats(t)
		if err := sendBulk(t, nil, a.peerOnHost, size); err != nil {
			t.Errorf("TCP: %v", err)
		}
		sent2, received2 := deviceStats(t)
		// Half of the packets that size takes without offloads.
		const maxPackets = size / 1200 / 2
		if sent, received := sent2-sent, received2-received; sent > maxPackets || received > maxPackets {
			t.Errorf("TCP: %d packets sent and %d received; want at most %d, or this doesn't test offloads", sent, received, maxPackets)
		} else {
			t.Logf("TCP: %d packets sent and %d received", sent, received)
		}
		if err := sendBulk(t, n.cont, a.far, size/8); err != nil {
			t.Errorf("TCP from the container to an accepted route: %v", err)
		}
	})
}

// TestSlotUDPBatch checks datagrams that a program sends or gets in batches, as
// QUIC does.
func TestSlotUDPBatch(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	const segments, segmentSize = 20, 1100
	batch := make([]byte, segments*segmentSize)
	io.ReadFull(bulkData(), batch)
	send := func(c *net.UDPConn, to netip.AddrPort) error {
		oob := make([]byte, unix.CmsgSpace(2))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		h.Level, h.Type = unix.SOL_UDP, unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
		binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], segmentSize)
		_, _, err := c.WriteMsgUDPAddrPort(batch, oob, to)
		return err
	}
	receive := func(c *net.UDPConn) (from netip.AddrPort, err error) {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		seen := map[int]bool{}
		for len(seen) < segments {
			buf := make([]byte, 2*segmentSize)
			var size int
			if size, from, err = c.ReadFromUDPAddrPort(buf); err != nil {
				return from, fmt.Errorf("after %d datagrams: %w", len(seen), err)
			}
			i := bytes.Index(batch, buf[:size])
			if size != segmentSize || i%segmentSize != 0 {
				return from, fmt.Errorf("got %d bytes that aren't a datagram from the batch", size)
			}
			seen[i] = true
		}
		return from, nil
	}
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		var server *net.UDPConn
		n.work.do(func() {
			var err error
			if server, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.peer, gsoPort))); err != nil {
				t.Fatal(err)
			}
		})
		defer server.Close()
		client, err := net.ListenUDP("udp", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		sent, received := deviceStats(t)
		if err := send(client, netip.AddrPortFrom(a.peerOnHost, gsoPort)); err != nil {
			t.Fatal(err)
		}
		from, err := receive(server)
		if err != nil {
			t.Fatalf("to the tailnet: %v", err)
		}
		if from.Addr() != a.self {
			t.Errorf("the peer got datagrams from %v; want %v", from, a.self)
		}
		if err := send(server, from); err != nil {
			t.Fatal(err)
		}
		if from, err = receive(client); err != nil {
			t.Fatalf("from the tailnet: %v", err)
		}
		if from.Addr().Unmap() != a.peerOnHost {
			t.Errorf("got datagrams from %v; want %v", from, a.peerOnHost)
		}
		sent2, received2 := deviceStats(t)
		t.Logf("%d datagrams took %d packets sent and %d received", segments, sent2-sent, received2-received)
	})
}

// setZeroChecksum changes the first two bytes of data so that the checksum of a UDP
// datagram with it is zero.
func setZeroChecksum(data []byte, src, dst netip.AddrPort) {
	data[0], data[1] = 0, 0
	b := make([]byte, header.UDPMinimumSize+len(data))
	header.UDP(b).Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(len(b))})
	copy(b[header.UDPMinimumSize:], data)
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber,
		tcpip.AddrFromSlice(src.Addr().AsSlice()), tcpip.AddrFromSlice(dst.Addr().AsSlice()), uint16(len(b)))
	binary.BigEndian.PutUint16(data, ^checksum.Checksum(b, sum))
}

// TestSlotZeroChecksum checks that a datagram arrives if its checksum happens to be
// zero, which looks as if there is none. Over IPv6, the kernel drops those that have
// none.
func TestSlotZeroChecksum(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		var server *net.UDPConn
		n.work.do(func() {
			var err error
			if server, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.peer, gsoPort))); err != nil {
				t.Fatal(err)
			}
		})
		defer server.Close()
		client, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.peerOnHost, gsoPort)))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		data, buf := []byte("??data"), make([]byte, 100)
		setZeroChecksum(data, client.LocalAddr().(*net.UDPAddr).AddrPort(), netip.AddrPortFrom(a.peerOnHost, gsoPort))
		if _, err := client.Write(data); err != nil {
			t.Fatal(err)
		}
		server.SetReadDeadline(time.Now().Add(2 * time.Second))
		size, from, err := server.ReadFromUDPAddrPort(buf)
		if err != nil || !bytes.Equal(buf[:size], data) {
			t.Fatalf("the peer got %q, %v; want %q", buf[:size], err, data)
		}
		setZeroChecksum(data, netip.AddrPortFrom(a.peer, gsoPort), from)
		if _, err := server.WriteToUDPAddrPort(data, from); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		if size, err = client.Read(buf); err != nil || !bytes.Equal(buf[:size], data) {
			t.Errorf("this host got %q, %v; want %q", buf[:size], err, data)
		}
	})
}

// TestSlotSmallMTU checks that the host learns of a smaller MTU somewhere in the
// tailnet, for itself and for its containers.
func TestSlotSmallMTU(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	natFrom(t, "cont0")
	serveBulk(t, n.far)
	ip(t, "link set tailscale1 mtu 1400")
	n.work.do(func() {
		// Only the route has the smaller MTU. The network device would drop
		// what far sends, without an error.
		ip(t, `
			link set tailscale0 mtu 1400
			route replace 10.50.0.0/24 dev far0 mtu lock 1280
			-6 route replace fd00:50::/64 dev far0 metric 256 mtu lock 1280`)
	})
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		for name, h := range map[string]*otherHost{"host": nil, "container": n.cont} {
			if err := sendBulk(t, h, a.far, 1<<20); err != nil {
				t.Errorf("TCP from the %s: %v", name, err)
			}
			var got string
			on(h, func() { got = ip(t, "route get "+a.far.String()) })
			if !strings.Contains(got, "mtu 1280") {
				t.Errorf("the %s didn't learn of the MTU:\n%s", name, got)
			}
		}
		// The next change of the routes must not make the host forget it.
		n.router.mu.Lock()
		err := n.router.reconcileLocked()
		n.router.mu.Unlock()
		if got := ip(t, "route get "+a.far.String()); err != nil || !strings.Contains(got, "mtu 1280") {
			t.Errorf("the host forgot the MTU: %v\n%s", err, got)
		}
	})
}

// TestSlotRefusedPort checks that programs hear of a closed port in the tailnet
// at once.
func TestSlotRefusedPort(t *testing.T) {
	if !onPrivateHost(t) {
		return
	}
	n := newSlotNet(t)
	natFrom(t, "cont0")
	forSlotNetAddrs(t, func(t *testing.T, a slotNetAddrs) {
		for name, h := range map[string]*otherHost{"host": nil, "container": n.cont} {
			for _, dst := range []netip.Addr{a.peerOnHost, a.far} {
				for _, network := range []string{"tcp", "udp"} {
					if _, err := ask(t, h, network, dst, 2*time.Second); !errors.Is(err, unix.ECONNREFUSED) {
						t.Errorf("%s from the %s to %v: got error %v; want %v", network, name, dst, err, unix.ECONNREFUSED)
					}
				}
			}
		}
	})
}
