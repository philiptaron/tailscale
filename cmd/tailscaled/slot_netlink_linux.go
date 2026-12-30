// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// rtnl is a connection to the part of the kernel that has the addresses, routes
// and policy rules.
//
// It is this low-level because github.com/tailscale/netlink can't set the
// protocol of a policy rule.
type rtnl struct {
	conn *netlink.Conn
}

func dialRTNL() (*rtnl, error) {
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil, err
	}
	return &rtnl{conn}, nil
}

func (c *rtnl) Close() error { return c.conn.Close() }

// rtnlFault, if non-nil, makes a change fail if it returns an error. It's for
// tests.
var rtnlFault func(netlink.Message) error

// change asks the kernel for a change, and waits until it's done. The header is
// the one for this type of message.
func (c *rtnl) change(typ netlink.HeaderType, flags netlink.HeaderFlags, header []byte, attrs func(*netlink.AttributeEncoder)) error {
	m := netlink.Message{
		Header: netlink.Header{Type: typ, Flags: flags | netlink.Request | netlink.Acknowledge},
		Data:   header,
	}
	if attrs != nil {
		ae := netlink.NewAttributeEncoder()
		attrs(ae)
		b, err := ae.Encode()
		if err != nil {
			return err
		}
		m.Data = append(m.Data[:len(header):len(header)], b...)
	}
	if rtnlFault != nil {
		if err := rtnlFault(m); err != nil {
			return err
		}
	}
	_, err := c.conn.Execute(m)
	return err
}

// rtnlObject is an address, route or rule, as the kernel describes it.
type rtnlObject struct {
	data  []byte // all of the message
	attrs map[uint16][]byte
}

// num returns an attribute that is an 8-bit or 32-bit number, or 0 without it.
func (o rtnlObject) num(attr uint16) uint32 {
	switch b := o.attrs[attr]; len(b) {
	case 1:
		return uint32(b[0])
	case 4:
		return binary.NativeEndian.Uint32(b)
	}
	return 0
}

// list returns all objects of one IP version. The type is that of the request,
// such as [unix.RTM_GETROUTE].
func (c *rtnl) list(typ netlink.HeaderType, family uint8) ([]rtnlObject, error) {
	header := make([]byte, unix.SizeofRtMsg) // of a rule, too
	if typ == unix.RTM_GETADDR {
		header = header[:unix.SizeofIfAddrmsg]
	}
	header[0] = family
	for range 5 {
		ret, err := c.listOnce(typ, header)
		if !errors.Is(err, errListInterrupted) {
			return ret, err
		}
	}
	return nil, errListInterrupted
}

var errListInterrupted = errors.New("it keeps changing")

func (c *rtnl) listOnce(typ netlink.HeaderType, header []byte) ([]rtnlObject, error) {
	msgs, err := c.conn.Execute(netlink.Message{
		Header: netlink.Header{Type: typ, Flags: netlink.Request | netlink.Dump},
		Data:   header,
	})
	if err != nil {
		return nil, err
	}
	var ret []rtnlObject
	for _, m := range msgs {
		if m.Header.Flags&netlink.DumpInterrupted != 0 {
			return nil, errListInterrupted
		}
		// Without IPv6, the kernel lists the objects of all other
		// families instead.
		if len(m.Data) < len(header) || m.Data[0] != header[0] {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[len(header):])
		if err != nil {
			return nil, err
		}
		o := rtnlObject{m.Data, map[uint16][]byte{}}
		for ad.Next() {
			o.attrs[ad.Type()] = ad.Bytes()
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
		ret = append(ret, o)
	}
	return ret, nil
}

// gateways returns the gateways of a route.
func (o rtnlObject) gateways() (ret []netip.Addr) {
	add := func(b []byte) {
		if ip, ok := netip.AddrFromSlice(b); ok {
			ret = append(ret, ip)
		}
	}
	add(o.attrs[unix.RTA_GATEWAY])
	// A route with several of them has a list. Each has a header, which starts
	// with its length, and its own attributes.
	for b := o.attrs[unix.RTA_MULTIPATH]; len(b) >= unix.SizeofRtNexthop; {
		size := int(binary.NativeEndian.Uint16(b))
		if size < unix.SizeofRtNexthop || size > len(b) {
			break
		}
		if ad, err := netlink.NewAttributeDecoder(b[unix.SizeofRtNexthop:size]); err == nil {
			for ad.Next() {
				if ad.Type() == unix.RTA_GATEWAY {
					add(ad.Bytes())
				}
			}
		}
		b = b[size:]
	}
	return ret
}

// delete deletes an object that list returned. It sends back what the kernel
// said, as "ip rule flush" does, so that the kernel can't mistake it for
// another.
func (c *rtnl) delete(typ netlink.HeaderType, o rtnlObject) error {
	err := c.change(typ, 0, o.data, nil)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EADDRNOTAVAIL) {
		return nil // It's gone already.
	}
	return err
}

// deleteAll deletes the objects of one IP version that match, until the kernel
// lists no more of them.
func (c *rtnl) deleteAll(get, del netlink.HeaderType, family uint8, match func(rtnlObject) bool) error {
	for range 5 {
		objs, err := c.list(get, family)
		if errors.Is(err, unix.EAFNOSUPPORT) {
			return nil // The host has IPv6 turned off.
		}
		if err != nil {
			return err
		}
		found := false
		for _, o := range objs {
			if match(o) {
				found = true
				if err := c.delete(del, o); err != nil {
					return err
				}
			}
		}
		if !found {
			return nil
		}
	}
	return errors.New("they keep coming back")
}

// ipVersion returns the name of an address family, for messages.
func ipVersion(family uint8) string {
	if family == unix.AF_INET6 {
		return "IPv6"
	}
	return "IPv4"
}
