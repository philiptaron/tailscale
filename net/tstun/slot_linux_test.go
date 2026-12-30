// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package tstun

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
)

// slotAddrs are addresses of one IP version, as slot 1 sees them.
type slotAddrs struct {
	name                    string
	icmp                    ipproto.Proto
	selfOnHost, self        netip.Addr
	peerOnHost, peer        netip.Addr
	dnsOnHost, dns          netip.Addr
	subnet                  netip.Addr // in a subnet route
	stranger                netip.Addr // on the LAN of this host
	slot0, slot2, slot2Self netip.Addr // of other tailnets, on the host
}

var slotTestAddrs = []slotAddrs{{
	name:       "IPv4",
	icmp:       ipproto.ICMPv4,
	selfOnHost: netip.MustParseAddr("240.1.2.3"),
	self:       netip.MustParseAddr("100.65.2.3"),
	peerOnHost: netip.MustParseAddr("240.63.255.1"),
	peer:       netip.MustParseAddr("100.127.255.1"),
	dnsOnHost:  netip.MustParseAddr("240.36.100.100"),
	dns:        netip.MustParseAddr("100.100.100.100"),
	subnet:     netip.MustParseAddr("10.1.2.3"),
	stranger:   netip.MustParseAddr("192.168.1.7"),
	slot0:      netip.MustParseAddr("100.127.255.1"),
	slot2:      netip.MustParseAddr("240.127.255.1"),
	slot2Self:  netip.MustParseAddr("240.65.2.3"),
}, {
	name:       "IPv6",
	icmp:       ipproto.ICMPv6,
	selfOnHost: netip.MustParseAddr("fd7a:115c:a201::1:203"),
	self:       netip.MustParseAddr("fd7a:115c:a1e0::1:203"),
	peerOnHost: netip.MustParseAddr("fd7a:115c:a201:ab12::9"),
	peer:       netip.MustParseAddr("fd7a:115c:a1e0:ab12::9"),
	dnsOnHost:  netip.MustParseAddr("fd7a:115c:a201::53"),
	dns:        netip.MustParseAddr("fd7a:115c:a1e0::53"),
	subnet:     netip.MustParseAddr("fd00:10::3"),
	stranger:   netip.MustParseAddr("2001:db8:1::7"),
	slot0:      netip.MustParseAddr("fd7a:115c:a1e0:ab12::9"),
	slot2:      netip.MustParseAddr("fd7a:115c:a202:ab12::9"),
	slot2Self:  netip.MustParseAddr("fd7a:115c:a202::1:203"),
}}

func forSlotAddrs(t *testing.T, f func(*testing.T, slotAddrs)) {
	for _, a := range slotTestAddrs {
		t.Run(a.name, func(t *testing.T) { f(t, a) })
	}
}

// testSum is a plain internet checksum.
func testSum(parts ...[]byte) uint16 {
	var n uint32
	for _, b := range parts {
		for i, c := range b {
			n += uint32(c) << (8 * (1 - i%2))
		}
	}
	for n > 0xffff {
		n = n>>16 + n&0xffff
	}
	return ^uint16(n)
}

// ipPacket returns an IP packet with correct checksums. The payload includes the
// header of the protocol, with zeros for the checksum.
func ipPacket(proto ipproto.Proto, src, dst netip.Addr, payload []byte) []byte {
	payload = slices.Clone(payload)
	pseudo := slices.Concat(src.AsSlice(), dst.AsSlice(), []byte{0, byte(proto), byte(len(payload) >> 8), byte(len(payload))})
	switch proto {
	case ipproto.TCP:
		binary.BigEndian.PutUint16(payload[16:], testSum(pseudo, payload))
	case ipproto.UDP:
		sum := testSum(pseudo, payload)
		if sum == 0 {
			sum = 0xffff
		}
		binary.BigEndian.PutUint16(payload[6:], sum)
	case ipproto.ICMPv4:
		binary.BigEndian.PutUint16(payload[2:], testSum(payload))
	case ipproto.ICMPv6:
		binary.BigEndian.PutUint16(payload[2:], testSum(pseudo, payload))
	}
	return withIPHeader(proto, src, dst, payload)
}

func withIPHeader(proto ipproto.Proto, src, dst netip.Addr, payload []byte) []byte {
	if src.Is4() {
		b := []byte{0x45, 0, 0, 0, 0x12, 0x34, 0, 0, 64, byte(proto), 0, 0}
		binary.BigEndian.PutUint16(b[2:], uint16(20+len(payload)))
		b = slices.Concat(b, src.AsSlice(), dst.AsSlice())
		binary.BigEndian.PutUint16(b[10:], testSum(b))
		return append(b, payload...)
	}
	b := []byte{0x60, 0, 0, 0, 0, 0, byte(proto), 64}
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	return slices.Concat(b, src.AsSlice(), dst.AsSlice(), payload)
}

// laterFragment returns a fragment that isn't the first.
func laterFragment(src, dst netip.Addr, data []byte) []byte {
	if src.Is4() {
		b := withIPHeader(ipproto.UDP, src, dst, data)
		b[6], b[7] = 0, 100
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:], testSum(b[:20]))
		return b
	}
	return withIPHeader(44, src, dst, append([]byte{byte(ipproto.UDP), 0, 3, 0x20, 1, 2, 3, 4}, data...))
}

// firstFragment returns the first part of a large datagram.
func firstFragment(src, dst netip.Addr) []byte {
	whole := ipPacket(ipproto.UDP, src, dst, udpDatagram(1000, 9, string(bytes.Repeat([]byte("abc"), 1000))))
	if src.Is4() {
		b := withIPHeader(ipproto.UDP, src, dst, whole[20:][:400])
		b[6], b[10], b[11] = 0x20, 0, 0
		binary.BigEndian.PutUint16(b[10:], testSum(b[:20]))
		return b
	}
	return withIPHeader(44, src, dst, append([]byte{byte(ipproto.UDP), 0, 0, 1, 1, 2, 3, 4}, whole[40:][:400]...))
}

const (
	tcpFIN = 1
	tcpSYN = 2
	tcpRST = 4
	tcpACK = 16
)

func tcpSegment(srcPort, dstPort uint16, flags byte, data string) []byte {
	b := make([]byte, 20, 20+len(data))
	binary.BigEndian.PutUint16(b, srcPort)
	binary.BigEndian.PutUint16(b[2:], dstPort)
	binary.BigEndian.PutUint32(b[4:], 0x01020304)
	b[12], b[13] = 5<<4, flags
	return append(b, data...)
}

func udpDatagram(srcPort, dstPort uint16, data string) []byte {
	b := make([]byte, 8, 8+len(data))
	binary.BigEndian.PutUint16(b, srcPort)
	binary.BigEndian.PutUint16(b[2:], dstPort)
	binary.BigEndian.PutUint16(b[4:], uint16(cap(b)))
	return append(b, data...)
}

// sctpChunk has a checksum that doesn't cover the addresses, so it can be
// anything here.
func sctpChunk(srcPort, dstPort uint16) []byte {
	b := []byte{0, 0, 0, 0, 1, 2, 3, 4, 0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 4}
	binary.BigEndian.PutUint16(b, srcPort)
	binary.BigEndian.PutUint16(b[2:], dstPort)
	return b
}

func (a slotAddrs) echo(reply bool) []byte {
	b := append(make([]byte, 8), "ping"...)
	switch {
	case a.icmp == ipproto.ICMPv4 && !reply:
		b[0] = 8
	case a.icmp == ipproto.ICMPv6 && !reply:
		b[0] = 128
	case a.icmp == ipproto.ICMPv6:
		b[0] = 129
	}
	return b
}

// slotTestTUN is a network device with two queues.
type slotTestTUN struct {
	tun.Device // nil
	reads      [2][][]byte
	writes     [2][][]byte
	writeErr   error
	disabled   []string // kinds of GRO
}

type slotTestQueue struct {
	dev *slotTestTUN
	i   int
}

func (q slotTestQueue) File() *os.File { return nil }

func (q slotTestQueue) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	at := tun.ReadPacketSpacing
	pkts := q.dev.reads[q.i]
	for i, b := range pkts {
		packets[i] = tun.ReadPacket{Offset: at, Size: copy(slab[at:], b)}
		at += len(b) + tun.ReadPacketSpacing
	}
	q.dev.reads[q.i] = nil
	return len(pkts), nil
}

func (d *slotTestTUN) Queues() []tun.Queue {
	return []tun.Queue{slotTestQueue{d, 0}, slotTestQueue{d, 1}}
}

func (d *slotTestTUN) WriteTo(flow int, bufs [][]byte, offset int) (int, error) {
	if d.writeErr != nil {
		return 0, d.writeErr
	}
	for _, b := range bufs {
		d.writes[flow] = append(d.writes[flow], bytes.Clone(b[offset:]))
	}
	return len(bufs), nil
}

func (d *slotTestTUN) Write(bufs [][]byte, offset int) (int, error) {
	return d.WriteTo(0, bufs, offset)
}
func (d *slotTestTUN) DisableTCPGRO()           { d.disabled = append(d.disabled, "TCP") }
func (d *slotTestTUN) DisableUDPGRO()           { d.disabled = append(d.disabled, "UDP") }
func (d *slotTestTUN) Close() error             { return nil }
func (d *slotTestTUN) Events() <-chan tun.Event { return nil }
func (d *slotTestTUN) BatchSize() int           { return 8 }

// newTestSlotDevice returns the device of slot 1.
func newTestSlotDevice(t testing.TB) (*SlotDevice, *slotTestTUN) {
	dev := new(slotTestTUN)
	d := NewSlotDevice(logger.TestLogger(t), 1, dev)
	d.SetAddrs(slotTestAddrs[0].self, slotTestAddrs[1].self)
	return d, dev
}

// fromHost returns what the tailnet gets of packets that the host sends.
func fromHost(t testing.TB, d *SlotDevice, queue int, pkts ...[]byte) (ret [][]byte) {
	t.Helper()
	d.Device.(*slotTestTUN).reads[queue] = pkts
	slab := make([]byte, 64<<10)
	packets := make([]tun.ReadPacket, 8)
	n, err := d.Queues()[queue].Read(slab, packets)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packets[:n] {
		ret = append(ret, slab[p.Offset:][:p.Size])
	}
	return ret
}

// fromTailnet returns what the host gets of packets that the tailnet sends.
func fromTailnet(t testing.TB, d *SlotDevice, queue int, pkts ...[]byte) [][]byte {
	t.Helper()
	const offset = 7
	bufs := make([][]byte, len(pkts))
	for i, b := range pkts {
		bufs[i] = append(make([]byte, offset), b...)
	}
	dev := d.Device.(*slotTestTUN)
	dev.writes[queue] = nil
	if n, err := d.WriteTo(queue, bufs, offset); n != len(bufs) || err != nil {
		t.Fatalf("WriteTo = %v, %v; want %d", n, err, len(bufs))
	}
	return dev.writes[queue]
}

func checkPackets(t *testing.T, what string, got [][]byte, want ...[]byte) {
	t.Helper()
	if !slices.EqualFunc(got, want, bytes.Equal) {
		t.Errorf("%s:\n got %x\nwant %x", what, got, want)
	}
}

func TestSlotDeviceTranslates(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		for _, tt := range []struct {
			name       string
			proto      ipproto.Proto
			out, reply []byte
		}{
			{"TCP", ipproto.TCP, tcpSegment(1000, 80, tcpSYN, "hello"), tcpSegment(80, 1000, tcpSYN|tcpACK, "hi")},
			{"UDP", ipproto.UDP, udpDatagram(1000, 53, "hello"), udpDatagram(53, 1000, "hi there")},
			{"SCTP", ipproto.SCTP, sctpChunk(1000, 9), sctpChunk(9, 1000)},
			{"echo", a.icmp, a.echo(false), a.echo(true)},
		} {
			for _, peer := range []struct {
				name            string
				onHost, tailnet netip.Addr
			}{
				{"peer", a.peerOnHost, a.peer},
				{"DNS", a.dnsOnHost, a.dns},
				{"subnet", a.subnet, a.subnet},
			} {
				for queue := range 2 {
					what := fmt.Sprintf("%s with %s in queue %d", tt.name, peer.name, queue)
					checkPackets(t, what,
						fromHost(t, d, queue, ipPacket(tt.proto, a.selfOnHost, peer.onHost, tt.out)),
						ipPacket(tt.proto, a.self, peer.tailnet, tt.out))
					checkPackets(t, what+", reply",
						fromTailnet(t, d, queue, ipPacket(tt.proto, peer.tailnet, a.self, tt.reply)),
						ipPacket(tt.proto, peer.onHost, a.selfOnHost, tt.reply))
				}
			}
		}

		for _, n := range []int{0, 1, 2, 7, 8, 1200} {
			data := bytes.Repeat([]byte{0xa5}, n)
			checkPackets(t, "later fragment",
				fromHost(t, d, 0, laterFragment(a.selfOnHost, a.peerOnHost, data)),
				laterFragment(a.self, a.peer, data))
			checkPackets(t, "later fragment, reply",
				fromTailnet(t, d, 0, laterFragment(a.peer, a.self, data)),
				laterFragment(a.peerOnHost, a.selfOnHost, data))
		}
	})
}

// TestSlotDeviceFirstFragment checks that the first fragment of a datagram, whose
// checksum covers all of it, gets the right one.
func TestSlotDeviceFirstFragment(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		checkPackets(t, "first fragment", fromHost(t, d, 0, firstFragment(a.selfOnHost, a.peerOnHost)), firstFragment(a.self, a.peer))
	})
}

func TestSlotDeviceUDPChecksum(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		zero := 0
		for i := range 1 << 16 {
			dgram := udpDatagram(1000, 53, string([]byte{byte(i >> 8), byte(i)}))
			want := ipPacket(ipproto.UDP, a.self, a.peer, dgram)
			if sum := want[len(want)-4:][:2]; sum[0] == 0xff && sum[1] == 0xff {
				zero++
			}
			got := fromHost(t, d, 0, ipPacket(ipproto.UDP, a.selfOnHost, a.peerOnHost, dgram))
			if len(got) != 1 || !bytes.Equal(got[0], want) {
				t.Fatalf("payload %d: got %x\nwant %x", i, got, want)
			}
		}
		if zero == 0 {
			t.Error("no datagram had a checksum of zero, sent as 0xffff")
		}

		// Here, the zero means that there is no checksum.
		dgram := udpDatagram(1000, 53, "hello")
		checkPackets(t, "no checksum",
			fromHost(t, d, 0, withIPHeader(ipproto.UDP, a.selfOnHost, a.peerOnHost, dgram)),
			withIPHeader(ipproto.UDP, a.self, a.peer, dgram))
		dgram = udpDatagram(53, 1000, "hello")
		checkPackets(t, "no checksum in a reply",
			fromTailnet(t, d, 0, withIPHeader(ipproto.UDP, a.peer, a.self, dgram)),
			withIPHeader(ipproto.UDP, a.peerOnHost, a.selfOnHost, dgram))
	})
}

// TestSlotDeviceZeroChecksum checks packets that have a checksum of zero before or
// after the translation.
func TestSlotDeviceZeroChecksum(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		for _, tt := range []struct {
			name       string
			proto      ipproto.Proto
			sum        int // offset of the checksum
			out, reply func(data string) []byte
		}{
			{"TCP", ipproto.TCP, 16,
				func(data string) []byte { return tcpSegment(1000, 80, tcpACK, data) },
				func(data string) []byte { return tcpSegment(80, 1000, tcpACK, data) }},
			{"UDP", ipproto.UDP, 6,
				func(data string) []byte { return udpDatagram(1000, 53, data) },
				func(data string) []byte { return udpDatagram(53, 1000, data) }},
			{"echo", a.icmp, 2,
				func(data string) []byte { return append(a.echo(false)[:8], data...) },
				func(data string) []byte { return append(a.echo(true)[:8], data...) }},
		} {
			// zeroSum returns data with which a packet's checksum is zero.
			zeroSum := func(src, dst netip.Addr, payload func(string) []byte) string {
				sum := func(data string) []byte {
					b := ipPacket(tt.proto, src, dst, payload(data))
					return b[len(b)-len(payload(data))+tt.sum:][:2]
				}
				data := string(sum("\x00\x00"))
				if got := sum(data); tt.proto == ipproto.UDP && string(got) != "\xff\xff" || tt.proto != ipproto.UDP && string(got) != "\x00\x00" {
					t.Fatalf("%s: the checksum is %x", tt.name, got)
				}
				return data
			}
			for what, out := range map[string][]byte{
				"before": tt.out(zeroSum(a.selfOnHost, a.peerOnHost, tt.out)),
				"after":  tt.out(zeroSum(a.self, a.peer, tt.out)),
			} {
				checkPackets(t, tt.name+", zero "+what,
					fromHost(t, d, 0, ipPacket(tt.proto, a.selfOnHost, a.peerOnHost, out)),
					ipPacket(tt.proto, a.self, a.peer, out))
			}
			for what, reply := range map[string][]byte{
				"before": tt.reply(zeroSum(a.peer, a.self, tt.reply)),
				"after":  tt.reply(zeroSum(a.peerOnHost, a.selfOnHost, tt.reply)),
			} {
				checkPackets(t, tt.name+" reply, zero "+what,
					fromTailnet(t, d, 0, ipPacket(tt.proto, a.peer, a.self, reply)),
					ipPacket(tt.proto, a.peerOnHost, a.selfOnHost, reply))
			}
			if tt.proto == ipproto.UDP {
				// The TUN device writes these as 0, not as 0xffff.
				asZero := func(b []byte, payloadLen int) []byte {
					sum := b[len(b)-payloadLen+tt.sum:]
					sum[0], sum[1] = 0, 0
					return b
				}
				out, reply := tt.out(zeroSum(a.selfOnHost, a.peerOnHost, tt.out)), tt.reply(zeroSum(a.peer, a.self, tt.reply))
				checkPackets(t, "UDP, zero from the TUN device",
					fromHost(t, d, 0, asZero(ipPacket(tt.proto, a.selfOnHost, a.peerOnHost, out), len(out))),
					ipPacket(tt.proto, a.self, a.peer, out))
				checkPackets(t, "UDP reply, zero from the peer's TUN device",
					fromTailnet(t, d, 0, asZero(ipPacket(tt.proto, a.peer, a.self, reply), len(reply))),
					ipPacket(tt.proto, a.peerOnHost, a.selfOnHost, reply))
			}
		}
	})
}

// TestSlotDeviceLastSlot checks the slot with the highest number.
func TestSlotDeviceLastSlot(t *testing.T) {
	d := NewSlotDevice(t.Logf, tsaddr.MaxSlot, new(slotTestTUN))
	d.SetAddrs(slotTestAddrs[0].self, slotTestAddrs[1].self)
	onHost := map[string][2]netip.Addr{ // self and peer
		"IPv4": {netip.MustParseAddr("255.129.2.3"), netip.MustParseAddr("255.191.255.1")},
		"IPv6": {netip.MustParseAddr("fd7a:115c:a23f::1:203"), netip.MustParseAddr("fd7a:115c:a23f:ab12::9")},
	}
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		self, peer := onHost[a.name][0], onHost[a.name][1]
		syn, synACK := tcpSegment(1000, 80, tcpSYN, ""), tcpSegment(80, 1000, tcpSYN|tcpACK, "")
		checkPackets(t, "from the host", fromHost(t, d, 0, ipPacket(ipproto.TCP, self, peer, syn)), ipPacket(ipproto.TCP, a.self, a.peer, syn))
		checkPackets(t, "from the tailnet", fromTailnet(t, d, 0, ipPacket(ipproto.TCP, a.peer, a.self, synACK)), ipPacket(ipproto.TCP, peer, self, synACK))
		checkPackets(t, "from slot 1's address", fromHost(t, d, 0, ipPacket(ipproto.TCP, a.selfOnHost, peer, syn)))
		checkPackets(t, "to slot 1", fromHost(t, d, 0, ipPacket(ipproto.TCP, self, a.peerOnHost, syn)))
	})
}

// TestSlotDeviceDrops checks what doesn't pass. TestSlotDeviceTranslates shows
// that the same kinds of packets otherwise do.
func TestSlotDeviceDrops(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		syn, ack := tcpSegment(1000, 80, tcpSYN, ""), tcpSegment(80, 1000, tcpACK, "")
		loopback, linkLocal, multicast := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("224.0.0.251")
		unspecified := netip.IPv4Unspecified()
		if a.self.Is6() {
			loopback, linkLocal, multicast = netip.IPv6Loopback(), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("ff02::fb")
			unspecified = netip.IPv6Unspecified()
			// IPv4 addresses in the form of IPv6 ones could be any of those
			// that aren't allowed.
			for _, v4 := range []netip.Addr{slotTestAddrs[0].slot2, slotTestAddrs[0].peerOnHost, slotTestAddrs[0].peer, slotTestAddrs[0].subnet} {
				mapped := netip.AddrFrom16(v4.As16())
				checkPackets(t, "to "+mapped.String(), fromHost(t, d, 0, ipPacket(ipproto.TCP, a.selfOnHost, mapped, syn)))
				checkPackets(t, "from "+mapped.String(), fromTailnet(t, d, 0, ipPacket(ipproto.TCP, mapped, a.self, ack)))
			}
		}

		for _, tt := range []struct {
			name     string
			src, dst netip.Addr
		}{
			{"forwarded for the LAN", a.stranger, a.peerOnHost},
			{"forwarded for the LAN, to a subnet", a.stranger, a.subnet},
			{"forwarded for another tailnet", a.slot0, a.peerOnHost},
			{"from slot 2's address", a.slot2Self, a.peerOnHost},
			{"from the untranslated address", a.self, a.peerOnHost},
			{"from another address of slot 1", a.peerOnHost, a.dnsOnHost},
			{"to slot 0", a.selfOnHost, a.slot0},
			{"to slot 0's DNS", a.selfOnHost, a.dns},
			{"to slot 2", a.selfOnHost, a.slot2},
			{"to loopback", a.selfOnHost, loopback},
			{"to a link-local address", a.selfOnHost, linkLocal},
			{"to a multicast address", a.selfOnHost, multicast},
			{"to no address", a.selfOnHost, unspecified},
		} {
			checkPackets(t, tt.name, fromHost(t, d, 0, ipPacket(ipproto.TCP, tt.src, tt.dst, syn)))
			checkPackets(t, tt.name+", fragment", fromHost(t, d, 0, laterFragment(tt.src, tt.dst, []byte("hello"))))
		}

		for _, tt := range []struct {
			name     string
			src, dst netip.Addr
		}{
			{"to a subnet of the host", a.peer, a.stranger},
			{"to another peer", a.peer, a.dns},
			{"to the translated address", a.peer, a.selfOnHost},
			{"to slot 2", a.peer, a.slot2Self},
			{"to a multicast address", a.peer, multicast},
			{"from a peer's translated address", a.peerOnHost, a.self},
			{"from slot 2", a.slot2, a.self},
			{"from loopback", loopback, a.self},
			{"from a link-local address", linkLocal, a.self},
			{"from a multicast address", multicast, a.self},
			{"from no address", unspecified, a.self},
		} {
			checkPackets(t, tt.name, fromTailnet(t, d, 0, ipPacket(ipproto.TCP, tt.src, tt.dst, ack)))
			checkPackets(t, tt.name+", fragment", fromTailnet(t, d, 0, laterFragment(tt.src, tt.dst, []byte("hello"))))
		}

		otherICMP := ipproto.ICMPv4
		icmpTypes := []byte{5, 9, 10, 13, 17, 18} // redirect, router discovery, timestamp, address mask
		if a.self.Is4() {
			otherICMP = ipproto.ICMPv6
		} else {
			icmpTypes = []byte{0, 130, 133, 134, 135, 136, 137} // multicast, router and neighbor discovery, redirect
		}
		payload := make([]byte, 64)
		if a.self.Is4() {
			short := ipPacket(ipproto.TCP, a.selfOnHost, a.peerOnHost, syn)
			short[0] = 0x44
			checkPackets(t, "IP header too short", fromHost(t, d, 0, short))
			short = ipPacket(ipproto.TCP, a.peer, a.self, ack)
			short[0] = 0x44
			checkPackets(t, "IP header too short from the tailnet", fromTailnet(t, d, 0, short))
		}
		for _, tt := range []struct {
			name  string
			proto ipproto.Proto
		}{
			{"GRE", ipproto.GRE},
			{"DCCP", ipproto.DCCP},
			{"TSMP", ipproto.TSMP},
			{"IP in IP", 4},
			{"ESP", 50},
			{"the other ICMP", otherICMP},
			{"hop-by-hop options", 0},
			{"routing header", 43},
			{"proto 255", 255},
		} {
			checkPackets(t, tt.name, fromHost(t, d, 0, withIPHeader(tt.proto, a.selfOnHost, a.peerOnHost, payload)))
			checkPackets(t, tt.name+" from the tailnet", fromTailnet(t, d, 0, withIPHeader(tt.proto, a.peer, a.self, payload)))
		}
		for _, typ := range icmpTypes {
			payload[0] = typ
			checkPackets(t, fmt.Sprintf("ICMP type %d", typ), fromHost(t, d, 0, ipPacket(a.icmp, a.selfOnHost, a.peerOnHost, payload)))
			checkPackets(t, fmt.Sprintf("ICMP type %d from the tailnet", typ), fromTailnet(t, d, 0, ipPacket(a.icmp, a.peer, a.self, payload)))
		}
	})
}

// TestSlotDeviceReplies checks that the tailnet can't open connections.
func TestSlotDeviceReplies(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		in := func(proto ipproto.Proto, src netip.Addr, payload []byte) bool {
			t.Helper()
			return len(fromTailnet(t, d, 0, ipPacket(proto, src, a.self, payload))) > 0
		}
		// The first segment of a connection has a SYN and no ACK. All others have
		// an ACK or a RST.
		for flags := range byte(64) {
			want := flags&tcpACK != 0 || flags&(tcpSYN|tcpRST) == tcpRST
			if got := in(ipproto.TCP, a.peer, tcpSegment(1000, 22, flags, "")); got != want {
				t.Errorf("a TCP segment from the tailnet with flags %06b passed: %v; want %v", flags, got, want)
			}
		}
		if in(a.icmp, a.peer, a.echo(false)) {
			t.Error("a ping from the tailnet passed")
		}
		for proto, segment := range map[ipproto.Proto]func(src, dst uint16) []byte{
			ipproto.UDP:  func(src, dst uint16) []byte { return udpDatagram(src, dst, "hello") },
			ipproto.SCTP: sctpChunk,
		} {
			if in(proto, a.peer, segment(9, 1000)) {
				t.Errorf("%v from the tailnet passed", proto)
			}
			fromHost(t, d, 0, ipPacket(proto, a.selfOnHost, a.peerOnHost, segment(1000, 9)))
			if !in(proto, a.peer, segment(9, 1000)) {
				t.Errorf("a reply by %v was dropped", proto)
			}
			for what, passed := range map[string]bool{
				"another port of the peer": in(proto, a.peer, segment(10, 1000)),
				"another port of the host": in(proto, a.peer, segment(9, 1001)),
				"another peer":             in(proto, a.subnet, segment(9, 1000)),
			} {
				if passed {
					t.Errorf("%v passed with %s", proto, what)
				}
			}

			// What the host may not send doesn't allow a reply either.
			fromHost(t, d, 0, ipPacket(proto, a.stranger, a.peerOnHost, segment(2000, 9)))
			fromHost(t, d, 0, ipPacket(proto, a.selfOnHost, a.slot0, segment(2000, 9)))
			if in(proto, a.peer, segment(9, 2000)) {
				t.Errorf("%v passed as a reply to a packet that was dropped", proto)
			}
		}

		// New rules keep the flows.
		d.SetAddrs(slotTestAddrs[0].self, slotTestAddrs[1].self)
		if !in(ipproto.UDP, a.peer, udpDatagram(9, 1000, "hello")) {
			t.Error("a reply was dropped after setting the same addresses again")
		}
	})
}

// TestSlotDeviceLogsNoAddress checks that before the slot has an address, the log
// says so.
func TestSlotDeviceLogsNoAddress(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		var got []string
		d := NewSlotDevice(func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }, 1, new(slotTestTUN))
		if a.self.Is4() {
			d.SetAddrs(netip.Addr{}, slotTestAddrs[1].self)
		} else {
			d.SetAddrs(slotTestAddrs[0].self, netip.Addr{})
		}
		out, in := ipPacket(ipproto.TCP, a.selfOnHost, a.peerOnHost, tcpSegment(1, 2, tcpSYN, "")), ipPacket(ipproto.TCP, a.peer, a.self, tcpSegment(2, 1, tcpACK, ""))
		fromHost(t, d, 0, out)
		fromTailnet(t, d, 0, in)
		if len(got) != 2 || !strings.HasSuffix(got[0], ": the slot has no "+a.name+" address yet") || !strings.HasSuffix(got[1], ": the slot has no "+a.name+" address yet") {
			t.Errorf("the log has %q", got)
		}
		d.SetAddrs(slotTestAddrs[0].self, slotTestAddrs[1].self)
		got = nil
		fromHost(t, d, 0, ipPacket(ipproto.TCP, a.stranger, a.peerOnHost, tcpSegment(1, 2, tcpSYN, "")))
		fromTailnet(t, d, 0, ipPacket(ipproto.TCP, a.peer, a.stranger, tcpSegment(2, 1, tcpACK, "")))
		if len(got) != 2 || !strings.Contains(got[0], "only this host's own address") || !strings.Contains(got[1], "it isn't for this host") {
			t.Errorf("with an address, the log has %q", got)
		}
	})
}

func TestSlotDeviceSetAddrs(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d := NewSlotDevice(t.Logf, 1, new(slotTestTUN))
		check := func(what string, selfOnHost, self netip.Addr, want bool) {
			t.Helper()
			if passed := len(fromHost(t, d, 0, ipPacket(ipproto.TCP, selfOnHost, a.peerOnHost, tcpSegment(1, 2, tcpSYN, "")))) > 0; passed != want {
				t.Errorf("%s: a packet from the host passed: %v; want %v", what, passed, want)
			}
			if passed := len(fromTailnet(t, d, 0, ipPacket(ipproto.TCP, a.peer, self, tcpSegment(2, 1, tcpACK, "")))) > 0; passed != want {
				t.Errorf("%s: a packet from the tailnet passed: %v; want %v", what, passed, want)
			}
		}
		self4, self6 := slotTestAddrs[0].self, slotTestAddrs[1].self
		check("before SetAddrs", a.selfOnHost, a.self, false)
		d.SetAddrs(self4, self6)
		check("with an address", a.selfOnHost, a.self, true)
		if a.self.Is4() {
			d.SetAddrs(netip.Addr{}, self6)
		} else {
			d.SetAddrs(self4, netip.Addr{})
		}
		check("without an address of this IP version", a.selfOnHost, a.self, false)
		d.SetAddrs(netip.Addr{}, netip.Addr{})
		check("without any address", a.selfOnHost, a.self, false)

		other := a.self.Next()
		d.SetAddrs(other, other)
		if a.self.Is4() {
			d.SetAddrs(other, self6)
		} else {
			d.SetAddrs(self4, other)
		}
		check("with another address", a.selfOnHost.Next(), other, true)
		check("the old address", a.selfOnHost, a.self, false)
	})
}

// TestSlotDeviceICMPErrors checks both the errors that the host gets about its
// packets, and those that it sends about packets from the tailnet.
func TestSlotDeviceICMPErrors(t *testing.T) {
	forSlotAddrs(t, func(t *testing.T, a slotAddrs) {
		d, _ := newTestSlotDevice(t)
		// icmpError returns an error from src to dst, about a packet.
		icmpError := func(typ byte, src, dst netip.Addr, about []byte) []byte {
			return ipPacket(a.icmp, src, dst, slices.Concat([]byte{typ, 0, 0, 0, 0, 0, 5, 0}, about))
		}
		types := []byte{3, 11}
		if a.self.Is6() {
			types = []byte{1, 2, 3, 4}
		}
		data := string(bytes.Repeat([]byte("abc"), 100))
		type quoted struct {
			name string
			sum  int // offset of a checksum that covers the addresses
			// packet returns the packet that an error is about.
			packet func(src, dst netip.Addr) []byte
		}
		tests := []quoted{
			{"TCP", 16, func(src, dst netip.Addr) []byte {
				return ipPacket(ipproto.TCP, src, dst, tcpSegment(1000, 80, tcpACK, data))
			}},
			{"UDP", 6, func(src, dst netip.Addr) []byte {
				return ipPacket(ipproto.UDP, src, dst, udpDatagram(1000, 53, data))
			}},
			{"echo", 2, func(src, dst netip.Addr) []byte { return ipPacket(a.icmp, src, dst, a.echo(false)) }},
			{"later fragment", -1, func(src, dst netip.Addr) []byte { return laterFragment(src, dst, []byte(data)) }},
			{"unknown protocol", -1, func(src, dst netip.Addr) []byte { return withIPHeader(99, src, dst, []byte(data)) }},
		}
		const optionsName = "TCP with IP options"
		options := bytes.Repeat([]byte{1}, 12) // that do nothing
		if a.self.Is4() {
			tests = append(tests,
				quoted{"first fragment", 6, firstFragment},
				quoted{optionsName, 16, func(src, dst netip.Addr) []byte {
					b := slices.Insert(ipPacket(ipproto.TCP, src, dst, tcpSegment(1000, 80, tcpACK, data)), 20, options...)
					b[0] = 0x45 + byte(len(options)/4)
					binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
					b[10], b[11] = 0, 0
					binary.BigEndian.PutUint16(b[10:], testSum(b[:20+len(options)]))
					return b
				}})
		} else {
			const fragmentHeaderLen = 8
			tests = append(tests, quoted{"first fragment", fragmentHeaderLen + 6, firstFragment})
		}
		for _, tt := range tests {
			ipHeaderLen := 20
			switch {
			case a.self.Is6():
				ipHeaderLen = 40
			case tt.name == optionsName:
				// The quote must have all of them.
				ipHeaderLen += len(options)
			}
			for _, typ := range types {
				// Routers quote as much as they like.
				for n := range len(tt.packet(a.self, a.peer)) + 1 {
					if n == ipHeaderLen+tt.sum+1 {
						continue // Half a checksum stays as it is.
					}
					var wantOnHost, wantInTailnet [][]byte
					if n >= ipHeaderLen {
						wantOnHost = [][]byte{icmpError(typ, a.subnet, a.selfOnHost, tt.packet(a.selfOnHost, a.peerOnHost)[:n])}
						wantInTailnet = [][]byte{icmpError(typ, a.self, a.peer, tt.packet(a.peer, a.self)[:n])}
					}
					what := fmt.Sprintf("type %d about %d bytes of %s", typ, n, tt.name)
					checkPackets(t, what,
						fromTailnet(t, d, 0, icmpError(typ, a.subnet, a.self, tt.packet(a.self, a.peer)[:n])),
						wantOnHost...)
					checkPackets(t, what+", from the host",
						fromHost(t, d, 0, icmpError(typ, a.selfOnHost, a.peerOnHost, tt.packet(a.peerOnHost, a.selfOnHost)[:n])),
						wantInTailnet...)
				}
			}
		}

		about := func(src, dst netip.Addr) []byte {
			return ipPacket(ipproto.UDP, src, dst, udpDatagram(1000, 53, data))
		}
		for _, tt := range []struct {
			name  string
			about []byte
		}{
			{"a packet to the host", about(a.peer, a.self)},
			{"a LAN machine's packet", about(a.stranger, a.peer)},
			{"the translated addresses", about(a.selfOnHost, a.peerOnHost)},
			{"a packet to slot 2", about(a.self, a.slot2)},
			{"a packet to itself", about(a.self, netip.IPv6Loopback())},
			{"a packet to slot 2, as an IPv6 address", about(a.self, netip.AddrFrom16(slotTestAddrs[0].slot2.As16()))},
			{"a packet to a subnet, as an IPv6 address", about(a.self, netip.AddrFrom16(slotTestAddrs[0].subnet.As16()))},
			{"no packet", nil},
			{"junk", bytes.Repeat([]byte{0xff}, 100)},
		} {
			checkPackets(t, "error about "+tt.name, fromTailnet(t, d, 0, icmpError(types[0], a.peer, a.self, tt.about)))
		}
		for _, tt := range []struct {
			name  string
			about []byte
		}{
			{"a packet from the host", about(a.selfOnHost, a.peerOnHost)},
			{"a packet to the LAN", about(a.peerOnHost, a.stranger)},
			{"a packet from slot 0", about(a.slot0, a.selfOnHost)},
			{"a packet from slot 2, as an IPv6 address", about(netip.AddrFrom16(slotTestAddrs[0].slot2.As16()), a.selfOnHost)},
			{"no packet", nil},
		} {
			checkPackets(t, "error from the host about "+tt.name, fromHost(t, d, 0, icmpError(types[0], a.selfOnHost, a.peerOnHost, tt.about)))
		}

		// An error that was damaged on the way must stay invalid.
		bad := icmpError(types[0], a.peer, a.self, about(a.self, a.peer))
		bad[len(bad)-1] ^= 1
		want := icmpError(types[0], a.peerOnHost, a.selfOnHost, about(a.selfOnHost, a.peerOnHost))
		want[len(want)-1] ^= 1
		checkPackets(t, "damaged error", fromTailnet(t, d, 0, bad), want)
	})
}

func TestSlotDeviceBatches(t *testing.T) {
	a := slotTestAddrs[0]
	d, dev := newTestSlotDevice(t)
	good := func(src, dst netip.Addr, i byte) []byte {
		return ipPacket(ipproto.TCP, src, dst, tcpSegment(1000, 80, tcpACK, string(i)))
	}
	drop := ipPacket(ipproto.TCP, a.stranger, a.stranger, tcpSegment(1000, 80, tcpACK, ""))

	checkPackets(t, "from the host",
		fromHost(t, d, 1, drop, good(a.selfOnHost, a.peerOnHost, 1), drop, drop, good(a.selfOnHost, a.peerOnHost, 2), drop),
		good(a.self, a.peer, 1), good(a.self, a.peer, 2))

	// The device itself reads from the first queue.
	dev.reads[0] = [][]byte{drop, good(a.selfOnHost, a.peerOnHost, 3)}
	slab, packets := make([]byte, 64<<10), make([]tun.ReadPacket, 8)
	if n, err := d.Read(slab, packets); n != 1 || err != nil {
		t.Errorf("Read = %v, %v; want 1", n, err)
	} else {
		checkPackets(t, "from the host, with Read", [][]byte{slab[packets[0].Offset:][:packets[0].Size]}, good(a.self, a.peer, 3))
	}

	bufs := [][]byte{good(a.peer, a.self, 1), slices.Clone(drop), good(a.peer, a.self, 2), slices.Clone(drop), good(a.peer, a.self, 3)}
	orig := slices.Clone(bufs)
	if n, err := d.WriteTo(1, bufs, 0); n != 5 || err != nil {
		t.Errorf("WriteTo = %v, %v; want 5", n, err)
	}
	checkPackets(t, "from the tailnet", dev.writes[1],
		good(a.peerOnHost, a.selfOnHost, 1), good(a.peerOnHost, a.selfOnHost, 2), good(a.peerOnHost, a.selfOnHost, 3))
	for i := range bufs {
		if &bufs[i][0] != &orig[i][0] {
			t.Errorf("WriteTo changed element %d of the caller's slice", i)
		}
	}

	dev.writeErr = unix.EIO
	if n, err := d.Write([][]byte{good(a.peer, a.self, 1)}, 0); n != 0 || err != unix.EIO {
		t.Errorf("Write to a failing device = %v, %v; want %v", n, err, unix.EIO)
	}
	if n, err := d.Write([][]byte{slices.Clone(drop)}, 0); n != 1 || err != nil {
		t.Errorf("Write of a dropped packet = %v, %v; want 1", n, err)
	}
}

// TestSlotDeviceGRO checks that tailscaled still finds out that the kernel can't
// combine packets, and can turn that off.
func TestSlotDeviceGRO(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want []string
	}{
		{nil, nil},
		{unix.EINVAL, []string{"TCP", "UDP"}},
	} {
		dev := &slotTestTUN{writeErr: tt.err}
		// This happens before there is an address.
		d := NewSlotDevice(t.Logf, 1, dev)
		w := Wrap(t.Logf, d, new(usermetric.Registry), eventbustest.NewBus(t))
		w.SetLinkFeaturesPostUp(nil)
		w.Close()
		if !slices.Equal(dev.disabled, tt.want) {
			t.Errorf("if writing returns %v, disabled %v; want %v", tt.err, dev.disabled, tt.want)
		}
		if tt.err == nil {
			if len(dev.writes[0]) != 2 {
				t.Fatalf("the probe wrote %d packets; want 2", len(dev.writes[0]))
			}
			dns := slotTestAddrs[0].dnsOnHost
			for _, b := range dev.writes[0] {
				tcp := slices.Clone(b[20:])
				tcp[16], tcp[17] = 0, 0 // the checksum
				if want := ipPacket(ipproto.TCP, dns, dns, tcp); !bytes.Equal(b[12:], want[12:]) {
					t.Errorf("the probe wrote %x; want %x", b, want)
				}
			}
		}
	}

	// Others can't use the probe's addresses.
	d, _ := newTestSlotDevice(t)
	dns := tsaddr.TailscaleServiceIP()
	checkPackets(t, "a packet like the probe's",
		fromTailnet(t, d, 0, ipPacket(ipproto.TCP, dns, dns, tcpSegment(1, 1, tcpACK, ""))))
}

func FuzzSlotDevice(f *testing.F) {
	for _, a := range slotTestAddrs {
		udp := ipPacket(ipproto.UDP, a.selfOnHost, a.peerOnHost, udpDatagram(1, 2, "hello"))
		f.Add(udp)
		f.Add(ipPacket(ipproto.TCP, a.peer, a.self, tcpSegment(1, 2, tcpACK, "hello")))
		f.Add(ipPacket(a.icmp, a.selfOnHost, a.peerOnHost, append([]byte{3, 0, 0, 0, 0, 0, 0, 0}, ipPacket(ipproto.UDP, a.peerOnHost, a.selfOnHost, udpDatagram(1, 2, "hello"))...)))
		f.Add(ipPacket(a.icmp, a.peer, a.self, append([]byte{3, 0, 0, 0, 0, 0, 0, 0}, ipPacket(ipproto.UDP, a.self, a.peer, udpDatagram(1, 2, "hello"))...)))
		f.Add(laterFragment(a.peer, a.self, []byte("hello")))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 60<<10 {
			return
		}
		d, _ := newTestSlotDevice(t)
		addrs := func(b []byte) (src, dst netip.Addr) {
			h, ok := parseIPHeader(b)
			if !ok {
				t.Fatalf("not an IP packet: %x", b)
			}
			return h.src, h.dst
		}
		for _, out := range fromHost(t, d, 0, bytes.Clone(b)) {
			src, dst := addrs(out)
			if src != slotTestAddrs[0].self && src != slotTestAddrs[1].self || isSlotAddr(dst.Unmap()) || !dst.IsGlobalUnicast() {
				t.Errorf("the host sent %v > %v", src, dst)
			}
		}
		for _, out := range fromTailnet(t, d, 0, bytes.Clone(b)) {
			src, dst := addrs(out)
			if src == slotTestAddrs[0].dnsOnHost && dst == src {
				continue // like the probe
			}
			if dst != slotTestAddrs[0].selfOnHost && dst != slotTestAddrs[1].selfOnHost || tsaddr.IsTailscaleIP(src.Unmap()) || !src.IsGlobalUnicast() {
				t.Errorf("the tailnet sent %v > %v", src, dst)
			}
		}
	})
}
