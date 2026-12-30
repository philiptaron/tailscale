// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import "net"

// These are in resolved.go since Tailscale 1.107, which reads more of
// systemd-resolved's settings.

// resolvedGlobalNameserver is an element of systemd-resolved's DNS property.
type resolvedGlobalNameserver struct {
	IfIndex int32
	Family  int32
	Address []byte
}

// resolvedGlobalDomain is an element of systemd-resolved's Domains property.
type resolvedGlobalDomain struct {
	IfIndex     int32
	Domain      string
	RoutingOnly bool
}

func slotLinkName(idx int) (string, error) {
	iface, err := net.InterfaceByIndex(idx)
	if err != nil {
		return "", err
	}
	return iface.Name, nil
}
