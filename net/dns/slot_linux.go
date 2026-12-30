// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package dns

import (
	"tailscale.com/feature"
	"tailscale.com/health"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
)

// HookSlotOSConfigurator, if set, replaces the choice of a DNS configurator for
// this host. A tailscaled that runs an extra tailnet slot sets it at startup.
// The host's own DNS settings, such as /etc/resolv.conf, belong to slot 0, so an
// extra slot must not write them, nor restore them when it cleans up.
var HookSlotOSConfigurator feature.Hook[func(logf logger.Logf, health *health.Tracker, interfaceName string) (OSConfigurator, error)]

// LinkDomain is a domain for which the host's resolver uses the DNS servers of
// one network interface.
type LinkDomain struct {
	Interface string // or empty for the host's global settings
	Domain    dnsname.FQDN
}

// SlotConfiguratorOpts are the parameters of [NewSlotConfigurator].
type SlotConfiguratorOpts struct {
	Logf      logger.Logf
	Health    *health.Tracker
	Slot      tsaddr.Slot
	Interface string // the slot's

	// OnLinkDomains is called, always by the same goroutine, when the domains
	// of the host's other interfaces change, and at first with those that are
	// there. The configurator doesn't apply a configuration before that.
	OnLinkDomains func([]LinkDomain)
}

var optNewSlotResolved feature.Hook[func(SlotConfiguratorOpts) (OSConfigurator, error)]

// NewSlotConfigurator returns an [OSConfigurator] for an extra tailnet slot. All
// it changes on the host are systemd-resolved's settings for the slot's own
// interface. If the host doesn't use systemd-resolved, it changes nothing.
//
// Its SetDNS never returns an error. The configurator tries again by itself, and
// has a warning for the user in the meantime.
func NewSlotConfigurator(opts SlotConfiguratorOpts) (OSConfigurator, error) {
	if f, ok := optNewSlotResolved.GetOk(); ok {
		return f(opts)
	}
	opts.Health.SetUnhealthy(slotDNSWarnable, health.Args{health.ArgError: "this tailscaled was built without support for systemd-resolved"})
	return NewNoopManager()
}

var slotDNSWarnable = health.Register(&health.Warnable{
	Code:     "slot-dns",
	Title:    "This tailnet's names don't work",
	Severity: health.SeverityMedium,
	Text: func(args health.Args) string {
		return "The devices in this tailnet can only be reached by address, because " + args[health.ArgError]
	},
})
