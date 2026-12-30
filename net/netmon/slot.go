// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import "tailscale.com/feature"

// HookFilterInterfaces is a hook for tailscaled to change the list of the
// host's interfaces before anything uses it. It isn't called for lists from
// [RegisterInterfaceGetter] or [HookInterfacesFallback].
var HookFilterInterfaces feature.Hook[func([]Interface) ([]Interface, error)]

func filterInterfaces(ifs []Interface) ([]Interface, error) {
	if f, ok := HookFilterInterfaces.GetOk(); ok {
		return f(ifs)
	}
	return ifs, nil
}
