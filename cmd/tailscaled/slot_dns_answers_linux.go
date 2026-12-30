// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_netstack && !ts_omit_osrouter

package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dns/resolvconffile"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/tsaddr"
	"tailscale.com/util/dnsname"
)

// answerQuery answers a DNS query from this host. In answers that are from the
// tailnet, it translates the addresses of devices to those that the host sees, and
// removes addresses that aren't for the tailnet to give out.
//
// Other answers pass as they are. They are from the host's own DNS resolver, and
// the same address may be one in the main tailnet there.
func (d *slotDNS) answerQuery(ctx context.Context, r *resolver.Resolver, q []byte, family string, from netip.AddrPort) (*resolver.Response, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return r.Query(ctx, q, family, from)
	}
	question, err := p.Question()
	if err != nil {
		return r.Query(ctx, q, family, from)
	}
	if question.Type == dnsmessage.TypePTR {
		if res := d.answerReverse(r, q, question.Name, family); res != nil {
			bs, err := withEDNS(q, res)
			return &resolver.Response{Bs: bs}, err
		}
	}

	res, local, err := r.QueryLocal(q, family)
	if !local && err == nil {
		if !d.hasName(question.Name) {
			if hostHasStubResolver() {
				return r.Query(ctx, q, family, from)
			}
			// The resolver would ask the host's DNS servers through the tailnet.
			bs, err := replyTo(q, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeRefused })
			return &resolver.Response{Bs: bs}, err
		}
		ctx, cancel := context.WithTimeout(ctx, dnsServerTimeout)
		defer cancel()
		// After a timeout, the resolver still uses the query for a while, and the
		// caller doesn't wait for that.
		res, err = r.Query(ctx, slices.Clone(q), family, from)
	}
	var bs []byte
	if err == nil {
		bs, err = d.toHost(question.Name, q, res.Bs, family)
	}
	if err == nil && local {
		bs, err = withEDNS(q, bs)
	}
	if err != nil {
		d.logf("DNS query for %q: %v", question.Name.String(), err)
		bs, err = replyTo(q, setNoAnswer)
	}
	return &resolver.Response{Bs: bs}, err
}

// dnsServerTimeout is how long the tailnet's DNS servers have for an answer.
// systemd-resolved asks tailscaled again after 5 seconds without one, and goes on
// like that for two minutes.
const dnsServerTimeout = 4 * time.Second

// setNoAnswer makes m the reply to a query to which the tailnet's DNS servers
// don't have a proper answer.
//
// It says why, in an Extended DNS Error (RFC 8914). Without one, systemd-resolved
// asks twice more, in case it was the query's format that failed. Before version
// 257, it always does.
func setNoAnswer(m *dnsmessage.Message) {
	m.RCode = dnsmessage.RCodeServerFailure
	for _, r := range m.Additionals { // if the client knows EDNS
		const extendedError, networkError = 15, 23
		data := append([]byte{0, networkError}, "no answer from the tailnet's DNS servers"...)
		r.Body.(*dnsmessage.OPTResource).Options = []dnsmessage.Option{{Code: extendedError, Data: data}}
	}
}

// hostHasStubResolver reports whether systemd-resolved is the host's DNS server.
func hostHasStubResolver() bool {
	conf, err := resolvconffile.ParseFile(resolvconffile.Path)
	return err == nil && len(conf.Nameservers) > 0 &&
		!slices.ContainsFunc(conf.Nameservers, func(ip netip.Addr) bool { return ip != stubResolver })
}

// hasName reports whether lookups of name go to the tailnet.
func (d *slotDNS) hasName(name dnsmessage.Name) bool {
	fqdn, err := dnsname.ToFQDN(name.String())
	if err != nil {
		return false
	}
	fqdn = lowerCase(fqdn)
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.ContainsFunc(d.accepted, func(d dnsname.FQDN) bool { return d.Contains(fqdn) })
}

// toHost returns an answer to q, a query for name, from the tailnet, with the
// addresses that the host sees.
func (d *slotDNS) toHost(name dnsmessage.Name, q, answer []byte, family string) ([]byte, error) {
	useTCP := func(m *dnsmessage.Message) { m.Truncated = true }
	if h, err := new(dnsmessage.Parser).Start(answer); err != nil {
		return nil, err
	} else if h.Truncated {
		// The client asks again with TCP, whatever is in here. And it may end
		// in the middle of a record.
		return replyTo(q, useTCP)
	}
	var m dnsmessage.Message
	if err := m.Unpack(answer); err != nil {
		return nil, err
	}
	changed := false
	change := func(old netip.Addr) (_ netip.Addr, ok bool) {
		ip := d.slot.ToHost(old)
		why := d.whyRefuseAddr(ip)
		if why != "" {
			d.logf("refused address %v for %q: %s", old, name.String(), why)
		}
		changed = changed || ip != old || why != ""
		return ip, why == ""
	}
	for _, records := range []*[]dnsmessage.Resource{&m.Answers, &m.Authorities, &m.Additionals} {
		var keep []dnsmessage.Resource
		for _, r := range *records {
			ip, ok := netip.Addr{}, true
			switch b := r.Body.(type) {
			case *dnsmessage.AResource:
				ip, ok = change(netip.AddrFrom4(b.A))
				b.A = ip.As4()
			case *dnsmessage.AAAAResource:
				ip, ok = change(netip.AddrFrom16(b.AAAA))
				b.AAAA = ip.As16()
			case *dnsmessage.SVCBResource:
				changeHints(b, change)
			case *dnsmessage.HTTPSResource:
				changeHints(&b.SVCBResource, change)
			}
			if ok {
				keep = append(keep, r)
			}
		}
		*records = keep
	}
	if !changed {
		return answer, nil
	}
	m.AuthenticData = false
	bs, err := m.Pack()
	if err == nil && family == "udp" && len(bs) > max(len(answer), 512) {
		// Pack doesn't compress some names that the server did, so the client
		// may not have room for this.
		return replyTo(q, useTCP)
	}
	return bs, err
}

// whyRefuseAddr returns why a name in the tailnet can't have ip, an address as the
// host sees it, or an empty string if it can.
//
// It can be outside the tailnet. An organization's names may be for networks that
// this host is in, or that it reaches through the main tailnet. The host's routes
// decide where connections go.
func (d *slotDNS) whyRefuseAddr(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return "no name has an address like that"
	}
	for s := range tsaddr.Slot(tsaddr.MaxSlot + 1) {
		if s != d.slot && (s.IPv4Range().Contains(ip) || s.IPv6Range().Contains(ip)) {
			return "it is for another tailnet on this host"
		}
	}
	return ""
}

// changeHints changes the addresses in a record for a service, and removes those
// for which change returns false.
func changeHints(r *dnsmessage.SVCBResource, change func(netip.Addr) (_ netip.Addr, ok bool)) {
	for _, key := range []dnsmessage.SVCParamKey{dnsmessage.SVCParamIPv4Hint, dnsmessage.SVCParamIPv6Hint} {
		old, ok := r.GetParam(key)
		if !ok {
			continue
		}
		size := 4
		if key == dnsmessage.SVCParamIPv6Hint {
			size = 16
		}
		var keep []byte
		for b := range slices.Chunk(old, size) {
			ip, ok := netip.AddrFromSlice(b)
			if ok {
				ip, ok = change(ip)
			}
			if ok {
				keep = append(keep, ip.AsSlice()...)
			}
		}
		if len(keep) > 0 {
			r.SetParam(key, keep)
		} else {
			r.DeleteParam(key) // It can't be empty.
		}
	}
}

// replyTo returns a reply to q without any records. The function edit can change
// it.
func replyTo(q []byte, edit func(*dnsmessage.Message)) ([]byte, error) {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		return nil, err
	}
	m.Response, m.RecursionAvailable = true, true
	m.AuthenticData = false
	m.Answers, m.Authorities = nil, nil
	// Without this one, the client would think that the server is an old one.
	m.Additionals = slices.DeleteFunc(m.Additionals, func(r dnsmessage.Resource) bool { return r.Header.Type != dnsmessage.TypeOPT })
	for _, r := range m.Additionals {
		*r.Body.(*dnsmessage.OPTResource) = dnsmessage.OPTResource{}
	}
	edit(&m)
	return m.Pack()
}

// withEDNS returns an answer that tailscaled itself has for q with an EDNS record,
// if q has one. After one without it, systemd-resolved would stop using EDNS with
// the slot, and start all lookups again that wait for an answer.
func withEDNS(q, answer []byte) ([]byte, error) {
	var a dnsmessage.Message
	if err := a.Unpack(answer); err != nil {
		return nil, err
	}
	return replyTo(q, func(m *dnsmessage.Message) {
		m.Header, m.Answers, m.Authorities = a.Header, a.Answers, a.Authorities
	})
}

// answerReverse answers a query for the name of an address that stands for one in
// the tailnet. It returns nil if name isn't for one or the tailnet doesn't have it.
func (d *slotDNS) answerReverse(r *resolver.Resolver, q []byte, name dnsmessage.Name, family string) []byte {
	host, ok := parseReverseName(name.String())
	if !ok {
		return nil
	}
	ip := d.slot.FromHost(host)
	if ip == host {
		return nil
	}
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		return nil
	}
	m.Questions[0].Name = dnsmessage.MustNewName(reverseName(ip))
	inTailnet, err := m.Pack()
	if err != nil {
		return nil
	}
	res, ok, err := r.QueryLocal(inTailnet, family)
	if err != nil || !ok || m.Unpack(res.Bs) != nil || len(m.Answers) == 0 {
		return nil
	}
	m.Questions[0].Name = name
	for i := range m.Answers {
		m.Answers[i].Header.Name = name
	}
	bs, err := m.Pack()
	if err != nil {
		return nil
	}
	return bs
}

// reverseName returns the domain name for looking up the name of ip.
func reverseName(ip netip.Addr) string {
	var b strings.Builder
	for _, n := range slices.Backward(ip.AsSlice()) {
		if ip.Is4() {
			fmt.Fprintf(&b, "%d.", n)
		} else {
			fmt.Fprintf(&b, "%x.%x.", n&0xf, n>>4)
		}
	}
	if ip.Is4() {
		return b.String() + "in-addr.arpa."
	}
	return b.String() + "ip6.arpa."
}

// parseReverseName returns the address that [reverseName] returns name for.
func parseReverseName(name string) (_ netip.Addr, ok bool) {
	name = strings.ToLower(name)
	s, is4 := strings.CutSuffix(name, ".in-addr.arpa.")
	if !is4 {
		if s, ok = strings.CutSuffix(name, ".ip6.arpa."); !ok {
			return netip.Addr{}, false
		}
	}
	parts := strings.Split(s, ".")
	slices.Reverse(parts)
	sep := "."
	if !is4 {
		var groups []string
		for digits := range slices.Chunk(parts, 4) {
			groups = append(groups, strings.Join(digits, ""))
		}
		parts, sep = groups, ":"
	}
	ip, err := netip.ParseAddr(strings.Join(parts, sep))
	return ip, err == nil && reverseName(ip) == name
}
