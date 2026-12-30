// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package tstun

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

// SlotDevice is the network device of an extra slot, on a host that has joined
// several tailnets. The host sees the slot's tailnet under addresses of the
// slot, and tailscaled sees it under Tailscale's own. The device translates
// between them. See [tsaddr.Slot].
//
// It also keeps the host and the tailnet apart. Only packets from the host's own
// address in the slot pass, and replies to them. A peer can't open a connection,
// but if a TCP segment claims to belong to one, whether that is so is left to the
// kernel. The policies of the tailnet and the firewall of the host have no say in
// any of this.
type SlotDevice struct {
	tun.Device
	slot    tsaddr.Slot
	logf    logger.Logf // rate-limited
	queues  []tun.Queue
	writeTo func(flow int, bufs [][]byte, offset int) (int, error)
	self    atomic.Pointer[slotSelf] // nil if the slot has no address
}

// slotSelf is what a SlotDevice knows about this host.
type slotSelf struct {
	ip4, ip6 netip.Addr // in the tailnet; either can be invalid
	replies  *filter.Filter
}

// NewSlotDevice returns dev as an extra slot uses it. Nothing passes before a
// call to [SlotDevice.SetAddrs].
func NewSlotDevice(logf logger.Logf, s tsaddr.Slot, dev tun.Device) *SlotDevice {
	d := &SlotDevice{
		Device:  dev,
		slot:    s,
		logf:    logger.RateLimitedFn(logf, time.Minute, 5, 10),
		writeTo: tun.WriteToOf(dev),
	}
	for _, q := range tun.QueuesOf(dev) {
		d.queues = append(d.queues, slotQueue{q, d})
	}
	return d
}

// SetAddrs sets this host's own addresses in the tailnet. Without a valid
// address, no packets of that IP version pass.
func (d *SlotDevice) SetAddrs(ip4, ip6 netip.Addr) {
	var own netipx.IPSetBuilder
	for _, ip := range []netip.Addr{ip4, ip6} {
		if ip.IsValid() {
			own.Add(ip)
		}
	}
	ownSet, err := own.IPSet()
	if err != nil {
		panic(err) // can't happen for single addresses
	}
	var old *filter.Filter
	if self := d.self.Load(); self != nil {
		old = self.replies
	}
	d.self.Store(&slotSelf{
		ip4:     ip4,
		ip6:     ip6,
		replies: filter.NewShieldsUpFilter(ownSet, &netipx.IPSet{}, old, d.logf),
	})
}

// addr returns this host's own address for an IP version, or an invalid one.
func (s *slotSelf) addr(ipVersion uint8) netip.Addr {
	switch {
	case s == nil:
	case ipVersion == 4:
		return s.ip4
	case ipVersion == 6:
		return s.ip6
	}
	return netip.Addr{}
}

type slotQueue struct {
	tun.Queue
	d *SlotDevice
}

// Read implements [tun.Reader].
func (q slotQueue) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	n, err := q.Queue.Read(slab, packets)
	p := parsedPacketPool.Get().(*packet.Parsed)
	defer parsedPacketPool.Put(p)
	kept := packets[:0]
	for _, meta := range packets[:n] {
		p.Decode(slab[meta.Offset:][:meta.Size])
		if q.d.toTailnet(p) {
			kept = append(kept, meta)
		}
	}
	return len(kept), err
}

// Queues implements [tun.MultiQueueDevice].
func (d *SlotDevice) Queues() []tun.Queue { return d.queues }

// Read implements [tun.Reader].
func (d *SlotDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	return d.queues[0].Read(slab, packets)
}

// Write implements [tun.Device].
func (d *SlotDevice) Write(bufs [][]byte, offset int) (int, error) {
	return d.WriteTo(0, bufs, offset)
}

// WriteTo implements [tun.MultiQueueDevice].
func (d *SlotDevice) WriteTo(flow int, bufs [][]byte, offset int) (int, error) {
	p := parsedPacketPool.Get().(*packet.Parsed)
	defer parsedPacketPool.Put(p)
	kept := bufs
	copied := false
	for i, buf := range bufs {
		p.Decode(buf[offset:])
		if d.toHost(p) {
			if copied {
				kept = append(kept, buf)
			}
		} else if !copied {
			// The caller can use its slice again, so leave that alone.
			kept, copied = append(make([][]byte, 0, len(bufs)), bufs[:i]...), true
		}
	}
	if len(kept) == 0 {
		return len(bufs), nil
	}
	if _, err := d.writeTo(flow, kept, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

// DisableUDPGRO implements [tun.GRODevice].
func (d *SlotDevice) DisableUDPGRO() {
	if dev, ok := d.Device.(tun.GRODevice); ok {
		dev.DisableUDPGRO()
	}
}

// DisableTCPGRO implements [tun.GRODevice].
func (d *SlotDevice) DisableTCPGRO() {
	if dev, ok := d.Device.(tun.GRODevice); ok {
		dev.DisableTCPGRO()
	}
}

// toTailnet translates a packet from the host, and remembers that it can get a
// reply. It returns false for packets that mustn't pass.
func (d *SlotDevice) toTailnet(p *packet.Parsed) bool {
	src, dst := p.Src.Addr(), p.Dst.Addr()
	if dst.IsMulticast() || dst.IsLinkLocalUnicast() {
		return false // The kernel sends these on any interface.
	}
	self := d.self.Load()
	own := self.addr(p.IPVersion)
	if !own.IsValid() {
		d.logf("dropped %v: the slot has no IPv%d address yet", p, p.IPVersion)
		return false
	}
	if src != d.slot.ToHost(own) {
		// Traffic that the host forwards for others ends up here, unless
		// the host gives it its own address, as it does for containers.
		d.logf("dropped %v: only this host's own address can send to the tailnet", p)
		return false
	}
	peer, ok := d.peerFromHost(dst)
	if !ok {
		d.logf("dropped %v: the destination isn't in this slot", p)
		return false
	}
	if !canTranslate(p) {
		d.logf("dropped %v: unsupported protocol", p)
		return false
	}
	if p.IsError() && !translateQuoted(p,
		d.peerFromHost,
		func(ip netip.Addr) (netip.Addr, bool) { return own, ip == src },
	) {
		d.logf("dropped %v: an ICMP error about someone else's packet", p)
		return false
	}
	if !setAddrs(p, own, peer) {
		return false
	}
	resp, _ := self.replies.RunOut(p, 0)
	return resp == filter.Accept
}

// toHost translates a packet from the tailnet. It returns false for packets that
// mustn't pass.
func (d *SlotDevice) toHost(p *packet.Parsed) bool {
	src, dst := p.Src.Addr(), p.Dst.Addr()
	if isGROProbe(p) {
		return setAddrs(p, d.slot.ToHost(src), d.slot.ToHost(dst))
	}
	self := d.self.Load()
	own := self.addr(p.IPVersion)
	if !own.IsValid() {
		d.logf("dropped %v: the slot has no IPv%d address yet", p, p.IPVersion)
		return false
	}
	if dst != own {
		d.logf("dropped %v: it isn't for this host", p)
		return false
	}
	peer, ok := d.peerFromTailnet(src)
	if !ok {
		d.logf("dropped %v: the source can't be in a tailnet", p)
		return false
	}
	if !canTranslate(p) {
		d.logf("dropped %v: unsupported protocol", p)
		return false
	}
	if self.replies.RunIn(p, 0) != filter.Accept {
		d.logf("dropped %v: not a reply", p)
		return false
	}
	if p.IPProto == ipproto.TCP && p.TCPFlags&(packet.TCPAck|packet.TCPRst) == 0 {
		// After the first segment of a connection, all others have an ACK or
		// a reset. The kernel's answer to one without would tell a peer
		// whether the port is open.
		d.logf("dropped %v: not part of a connection", p)
		return false
	}
	ownOnHost := d.slot.ToHost(own)
	if p.IsError() && !translateQuoted(p,
		func(ip netip.Addr) (netip.Addr, bool) { return ownOnHost, ip == own },
		d.peerFromTailnet,
	) {
		d.logf("dropped %v: an ICMP error about someone else's packet", p)
		return false
	}
	return setAddrs(p, peer, ownOnHost)
}

// allSlots are the ranges that contain those of all slots but 0.
var allSlots4, allSlots6 = netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("fd7a:115c:a200::/40")

func isSlotAddr(ip netip.Addr) bool { return allSlots4.Contains(ip) || allSlots6.Contains(ip) }

// isOther reports whether ip can be the address of one device outside the slots,
// such as one in a subnet route. An IPv4 address in the form of an IPv6 one can't:
// it could be any of those that aren't allowed.
func isOther(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && !isSlotAddr(ip)
}

// peerFromHost returns what the tailnet calls the address that ip is on the
// host. It returns false if the address belongs to another tailnet or can't
// belong to any.
func (d *SlotDevice) peerFromHost(ip netip.Addr) (_ netip.Addr, ok bool) {
	if inTailnet := d.slot.FromHost(ip); inTailnet != ip {
		return inTailnet, true
	}
	return ip, isOther(ip) && !tsaddr.IsTailscaleIP(ip)
}

// peerFromTailnet is the inverse of peerFromHost.
func (d *SlotDevice) peerFromTailnet(ip netip.Addr) (_ netip.Addr, ok bool) {
	if onHost := d.slot.ToHost(ip); onHost != ip {
		return onHost, true
	}
	return ip, isOther(ip)
}

// canTranslate reports whether p is a kind of packet that setAddrs understands.
// Extension headers of IPv6, other than for fragments, make the protocol
// unknown.
func canTranslate(p *packet.Parsed) bool {
	switch p.IPProto {
	case ipproto.TCP, ipproto.UDP, ipproto.SCTP, ipproto.Fragment:
		return true
	case ipproto.ICMPv4:
		return p.IPVersion == 4 && (p.IsEchoRequest() || p.IsEchoResponse() || p.IsError())
	case ipproto.ICMPv6:
		return p.IPVersion == 6 && (p.IsEchoRequest() || p.IsEchoResponse() || p.IsError())
	}
	return false
}

// isGROProbe reports whether p is one that probeTCPGRO writes, to see whether
// the kernel supports an optimization. The kernel can't forward it, because its
// TTL is zero.
func isGROProbe(p *packet.Parsed) bool {
	return p.IPVersion == 4 && p.IPProto == ipproto.TCP && p.Buffer()[8] == 0 &&
		p.Src.Addr() == tsaddr.TailscaleServiceIP() && p.Dst.Addr() == tsaddr.TailscaleServiceIP()
}

// icmpHeaderLen is the length of the header of an ICMP error. The start of the
// packet that caused it follows.
const icmpHeaderLen = 8

// translateQuoted translates the packet that an ICMP error quotes. Otherwise the
// kernel couldn't tell which connection the error is about. The two functions
// return false for an address that the packet can't have.
func translateQuoted(p *packet.Parsed, src, dst func(netip.Addr) (netip.Addr, bool)) bool {
	icmp := p.Transport()
	quoted := icmp[icmpHeaderLen:]
	h, ok := parseIPHeader(quoted)
	if !ok {
		return false
	}
	newSrc, srcOK := src(h.src)
	newDst, dstOK := dst(h.dst)
	if !srcOK || !dstOK {
		return false
	}
	// The error's own checksum covers the quoted packet. What changes in that
	// is within the first 128 bytes.
	var before [128]byte
	n := copy(before[:], quoted) &^ 1
	h.setAddrs(newSrc, newDst)
	updateChecksum(icmp[2:4], before[:n], quoted[:n])
	return true
}

// setAddrs replaces the addresses of p. It returns false if p has a header that
// isn't valid.
func setAddrs(p *packet.Parsed, src, dst netip.Addr) bool {
	h, ok := parseIPHeader(p.Buffer())
	if !ok {
		return false
	}
	h.setAddrs(src, dst)
	p.Src = netip.AddrPortFrom(src, p.Src.Port())
	p.Dst = netip.AddrPortFrom(dst, p.Dst.Port())
	return true
}

// ipHeader is the header of an IP packet that can be cut off anywhere after it.
// That is why this isn't a [packet.Parsed].
type ipHeader struct {
	b        []byte // the whole packet
	src, dst netip.Addr
	proto    ipproto.Proto // [ipproto.Fragment] for all but the first fragment
	payload  []byte
}

func parseIPHeader(b []byte) (h ipHeader, ok bool) {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		n := int(b[0]&0xf) * 4
		if n < 20 || n > len(b) {
			return h, false
		}
		h = ipHeader{
			b:       b,
			src:     netip.AddrFrom4([4]byte(b[12:])),
			dst:     netip.AddrFrom4([4]byte(b[16:])),
			proto:   ipproto.Proto(b[9]),
			payload: b[n:],
		}
		if binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			h.proto = ipproto.Fragment
		}
		return h, true
	case len(b) >= 40 && b[0]>>4 == 6:
		h = ipHeader{
			b:       b,
			src:     netip.AddrFrom16([16]byte(b[8:])),
			dst:     netip.AddrFrom16([16]byte(b[24:])),
			proto:   ipproto.Proto(b[6]),
			payload: b[40:],
		}
		const fragmentHeader = 44
		if h.proto == fragmentHeader && len(h.payload) >= 8 {
			h.proto = ipproto.Proto(h.payload[0])
			if binary.BigEndian.Uint16(h.payload[2:])&^7 != 0 {
				h.proto = ipproto.Fragment
			}
			h.payload = h.payload[8:]
		}
		return h, true
	}
	return h, false
}

// setAddrs replaces the addresses, and updates the checksums that cover them.
// Checksums that were wrong stay wrong.
func (h ipHeader) setAddrs(src, dst netip.Addr) {
	var addrs []byte
	if src.Is4() {
		addrs = h.b[12:20]
	} else {
		addrs = h.b[8:40]
	}
	var before [32]byte
	old := before[:copy(before[:], addrs)]
	copy(addrs, src.AsSlice())
	copy(addrs[len(addrs)/2:], dst.AsSlice())
	if src.Is4() {
		updateChecksum(h.b[10:12], old, addrs)
	}

	var at int
	switch h.proto {
	case ipproto.TCP:
		at = 16
	case ipproto.UDP:
		at = 6
	case ipproto.ICMPv6:
		at = 2
	default:
		return // The checksum, if any, doesn't cover the addresses.
	}
	if len(h.payload) < at+2 {
		return // This is a quoted packet, cut off before its checksum.
	}
	sum := h.payload[at : at+2]
	isUDP := h.proto == ipproto.UDP
	if isUDP && sum[0] == 0 && sum[1] == 0 {
		// Usually, the sender left it out. Tunnels do that even over IPv6. But
		// the package that reads from the kernel's TUN device fills in checksums,
		// and writes zero where UDP should have 0xffff.
		half := len(old) / 2
		pseudo := tun.PseudoHeaderChecksum(uint8(h.proto), old[:half], old[half:], uint16(len(h.payload)))
		if tun.Checksum(h.payload, pseudo) != 0xffff {
			return
		}
	}
	updateChecksum(sum, old, addrs)
	if isUDP && sum[0] == 0 && sum[1] == 0 {
		sum[0], sum[1] = 0xff, 0xff // This is the same number, but doesn't mean that it's left out.
	}
}

// updateChecksum updates an internet checksum after old, which it covers, has
// become new. This is equation 3 in RFC 1624. The lengths must be even.
func updateChecksum(sum, old, new []byte) {
	n := uint32(^binary.BigEndian.Uint16(sum))
	for i := 0; i < len(old); i += 2 {
		n += uint32(^binary.BigEndian.Uint16(old[i:]))
		n += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for n > 0xffff {
		n = n>>16 + n&0xffff
	}
	binary.BigEndian.PutUint16(sum, ^uint16(n))
}
