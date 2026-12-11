// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"testing"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/inventory"
)

func kpkg(name, src, ver string) inventory.Package {
	return inventory.Package{Name: name, Version: ver, SourceName: src, SourceVersion: ver, Manager: "dpkg"}
}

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
	got, dropped := dropInactiveKernels(pkgs, "6.8.0-147-generic\n")
	if n := kernelVersions(dropped); n != 2 {
		t.Errorf("dropped %d kernel versions, want 2 (150 and 155)", n)
	}
	want := map[string]bool{
		"linux-image-6.8.0-147-generic": true, "linux-modules-6.8.0-147-generic": true,
		"linux-modules-extra-6.8.0-147-generic": true,
		"linux-firmware":                        true, "linux-image-generic": true, "openssl": true,
	}
	if len(got) != len(want) {
		t.Fatalf("kept %d packages, want %d: %v", len(got), len(want), got)
	}
	for _, p := range got {
		if !want[p.Name] {
			t.Errorf("kept %s", p.Name)
		}
	}
	if all, d := dropInactiveKernels(pkgs, ""); len(d) != 0 || len(all) != len(pkgs) {
		t.Error("unknown running kernel must keep everything")
	}
}

// A newer kernel installed but not booted: its userspace bits are dropped,
// and vulnerabilities it fixes become one reboot finding.
func TestPendingKernel(t *testing.T) {
	pkgs := []inventory.Package{
		kpkg("linux-modules-6.8.0-147-generic", "linux", "6.8.0-147.147"),
		kpkg("linux-modules-6.8.0-155-generic", "linux", "6.8.0-155.155"),
		kpkg("linux-libc-dev", "linux", "6.8.0-155.155"),
		kpkg("openssl", "openssl", "3.0.13-0ubuntu3.18"),
	}
	kept, dropped := dropInactiveKernels(pkgs, "6.8.0-147-generic")
	groups, pending := splitKernelGroups(groupBySource(kept), dropped)
	if pending != "6.8.0-155.155" {
		t.Fatalf("pending = %q, want 6.8.0-155.155", pending)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2 (running kernel and openssl)", len(groups))
	}
	var kernel *pkgGroup
	for _, g := range groups {
		if isKernelGroup(g) {
			kernel = g
		}
	}
	if kernel == nil || kernel.version != "6.8.0-147.147" {
		t.Fatalf("running kernel group missing: %+v", groups)
	}
	kernel.vulns = []feeds.Vuln{
		{ID: "CVE-1", Fixed: "6.8.0-150.150"},
		{ID: "CVE-2", Fixed: "6.8.0-160.160"},
		{ID: "CVE-3"},
	}
	fixed := splitRebootFixed(kernel, pending)
	if len(fixed) != 1 || fixed[0].ID != "CVE-1" {
		t.Errorf("reboot fixes %v, want only CVE-1", fixed)
	}
	if len(kernel.vulns) != 2 {
		t.Errorf("remaining %v, want CVE-2 and CVE-3", kernel.vulns)
	}
}
