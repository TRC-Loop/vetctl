// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"regexp"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/inventory"
)

// kernelPkgRe matches per-version kernel packages, such as
// linux-image-6.8.0-147-generic or linux-modules-extra-6.8.0-147-generic,
// and captures the kernel version part (6.8.0-147).
var kernelPkgRe = regexp.MustCompile(`^linux-(?:image|modules|modules-extra|headers|tools|cloud-tools|objects|buildinfo|signatures|lib-rust)(?:-unsigned)?-(\d+\.\d+\.\d+-\d+)`)

// dropInactiveKernels removes packages of installed kernels that are not
// running. Old kernels stay installed for fallback after updates, and each
// one carries thousands of CVEs, but none of them is in use; the running
// kernel and kernel independent packages are kept. It returns the kept
// packages and how many old kernel versions were dropped.
func dropInactiveKernels(pkgs []inventory.Package, running string) ([]inventory.Package, int) {
	running = strings.TrimSpace(running)
	if running == "" {
		return pkgs, 0
	}
	keep := make([]inventory.Package, 0, len(pkgs))
	dropped := map[string]bool{}
	for _, p := range pkgs {
		m := kernelPkgRe.FindStringSubmatch(p.Name)
		if m == nil || strings.HasPrefix(running, m[1]) {
			keep = append(keep, p)
			continue
		}
		dropped[m[1]] = true
	}
	return keep, len(dropped)
}
