// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import (
	"errors"
	"testing"
)

func TestHookFilterInterfaces(t *testing.T) {
	all, err := GetInterfaceList()
	if err != nil || len(all) == 0 {
		t.Skipf("no interfaces to test with: %v", err)
	}
	restore := HookFilterInterfaces.SetForTest(func(ifs []Interface) ([]Interface, error) {
		if len(ifs) != len(all) {
			t.Errorf("the filter got %d interfaces; want all %d", len(ifs), len(all))
		}
		return ifs[:1], nil
	})
	if got, err := GetInterfaceList(); err != nil || len(got) != 1 {
		t.Errorf("filtered list has %d interfaces, %v; want 1", len(got), err)
	}
	restore()

	errFilter := errors.New("filter failed")
	t.Cleanup(HookFilterInterfaces.SetForTest(func([]Interface) ([]Interface, error) { return nil, errFilter }))
	if _, err := GetInterfaceList(); err != errFilter {
		t.Errorf("error = %v; want the filter's", err)
	}
}
