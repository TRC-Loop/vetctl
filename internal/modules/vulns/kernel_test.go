// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"testing"

	"github.com/TRC-Loop/vetctl/internal/inventory"
)

func TestDropInactiveKernels(t *testing.T) {
	pkgs := []inventory.Package{
		{Name: "linux-image-6.8.0-147-generic"},
		{Name: "linux-modules-6.8.0-147-generic"},
		{Name: "linux-modules-extra-6.8.0-147-generic"},
		{Name: "linux-image-6.8.0-155-generic"},
		{Name: "linux-headers-6.8.0-155"},
		{Name: "linux-image-unsigned-6.8.0-150-generic"},
		{Name: "linux-firmware"},
		{Name: "linux-image-generic"},
		{Name: "openssl"},
	}
	got, dropped := dropInactiveKernels(pkgs, "6.8.0-155-generic\n")
	if dropped != 2 {
		t.Errorf("dropped %d kernel versions, want 2 (147 and 150)", dropped)
	}
	want := map[string]bool{
		"linux-image-6.8.0-155-generic": true, "linux-headers-6.8.0-155": true,
		"linux-firmware": true, "linux-image-generic": true, "openssl": true,
	}
	if len(got) != len(want) {
		t.Fatalf("kept %d packages, want %d: %v", len(got), len(want), got)
	}
	for _, p := range got {
		if !want[p.Name] {
			t.Errorf("kept %s", p.Name)
		}
	}
	if all, n := dropInactiveKernels(pkgs, ""); n != 0 || len(all) != len(pkgs) {
		t.Error("unknown running kernel must keep everything")
	}
}
