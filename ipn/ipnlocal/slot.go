// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import "tailscale.com/net/tsaddr"

// Slot is the tailnet slot that this process runs. An extra slot's tailscaled sets
// it before anything else starts.
var Slot tsaddr.Slot

// RefusePeerAPIDNS makes PeerAPI refuse DNS queries. The tailscaled of an extra
// tailnet slot (see [tailscale.com/net/tsaddr.Slot]) sets it before anything else
// starts, because the answers would come from the host's own DNS servers.
var RefusePeerAPIDNS bool
