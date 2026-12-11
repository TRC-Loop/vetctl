// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
)

// kernelPkgRe matches per-version kernel packages, such as
// linux-image-6.8.0-147-generic or linux-modules-extra-6.8.0-147-generic,
// and captures the kernel version part (6.8.0-147).
var kernelPkgRe = regexp.MustCompile(`^linux-(?:image|modules|modules-extra|headers|tools|cloud-tools|objects|buildinfo|signatures|lib-rust)(?:-unsigned)?-(\d+\.\d+\.\d+-\d+)`)

// dropInactiveKernels removes packages of installed kernels that are not
// running. Old kernels stay installed for fallback after updates, and a new
// one waits for a reboot; each carries thousands of CVEs, but only the
// running kernel matters. It returns the kept and the dropped packages.
func dropInactiveKernels(pkgs []inventory.Package, running string) (keep, dropped []inventory.Package) {
	running = strings.TrimSpace(running)
	if running == "" {
		return pkgs, nil
	}
	keep = make([]inventory.Package, 0, len(pkgs))
	for _, p := range pkgs {
		m := kernelPkgRe.FindStringSubmatch(p.Name)
		if m == nil || strings.HasPrefix(running, m[1]) {
			keep = append(keep, p)
			continue
		}
		dropped = append(dropped, p)
	}
	return keep, dropped
}

// kernelVersions counts the distinct kernel versions among dropped packages.
func kernelVersions(dropped []inventory.Package) int {
	seen := map[string]bool{}
	for _, p := range dropped {
		if m := kernelPkgRe.FindStringSubmatch(p.Name); m != nil {
			seen[m[1]] = true
		}
	}
	return len(seen)
}

// isKernelGroup reports whether a source group builds the running kernel.
func isKernelGroup(g *pkgGroup) bool {
	return slices.ContainsFunc(g.binaries, kernelPkgRe.MatchString)
}

// splitKernelGroups finds the running kernel's groups and drops other
// versions of the same source packages (linux-libc-dev, linux-tools-common
// of a newer kernel that waits for a reboot). It returns the remaining
// groups and the newest source version newer than the running kernel ("" if
// none), taken from those groups and the dropped kernel packages.
func splitKernelGroups(groups []*pkgGroup, dropped []inventory.Package) ([]*pkgGroup, string) {
	kernelSrc := map[string]string{} // source -> running version
	manager := ""
	for _, g := range groups {
		if isKernelGroup(g) {
			kernelSrc[g.source] = g.version
			manager = g.manager
		}
	}
	if len(kernelSrc) == 0 {
		return groups, ""
	}
	var running string
	for _, v := range kernelSrc {
		running = v
	}
	pending := ""
	newer := func(v string) {
		if v != "" && inventory.Compare(manager, v, running) > 0 && (pending == "" || inventory.Compare(manager, v, pending) > 0) {
			pending = v
		}
	}
	for _, p := range dropped {
		if _, ok := kernelSrc[p.SourceName]; ok {
			newer(p.SourceVersion)
		}
	}
	out := groups[:0]
	for _, g := range groups {
		if v, ok := kernelSrc[g.source]; ok && g.version != v && !isKernelGroup(g) {
			newer(g.version)
			continue
		}
		out = append(out, g)
	}
	return out, pending
}

// splitRebootFixed removes the vulnerabilities an installed but not yet
// running kernel fixes, and returns them.
func splitRebootFixed(g *pkgGroup, pending string) []feeds.Vuln {
	if pending == "" {
		return nil
	}
	var fixed []feeds.Vuln
	g.vulns = slices.DeleteFunc(g.vulns, func(v feeds.Vuln) bool {
		if v.Fixed != "" && inventory.Compare(g.manager, pending, v.Fixed) >= 0 {
			fixed = append(fixed, v)
			return true
		}
		return false
	})
	return fixed
}

// rebootFinding is one finding for all kernel vulnerabilities a reboot
// fixes, instead of thousands of CVEs on the old kernel.
func rebootFinding(running, pending string, fixed []feeds.Vuln, p *prioritizer, manager string) finding.Finding {
	a := p.assess(fixed, manager)
	sev := finding.Medium
	if len(a.kev) > 0 {
		sev = finding.High
	}
	title := fmt.Sprintf("kernel %s: %d %s fixed by the installed %s, reboot to use it",
		running, len(fixed), plural(len(fixed), "vulnerability", "vulnerabilities"), pending)
	if len(a.kev) > 0 {
		title += " (KEV)"
	}
	d := fmt.Sprintf("The running kernel is %s. A newer kernel, %s, is already installed and fixes %d known %s, but it is only used after a reboot.\n\n%s",
		running, pending, len(fixed), plural(len(fixed), "vulnerability", "vulnerabilities"), p.vulnLines(a.ordered, 10))
	return finding.Finding{
		Check:    "kernel.reboot",
		Subject:  "kernel",
		Severity: sev,
		Title:    title,
		Detail:   d,
		Fix:      &finding.Fix{Commands: []string{"systemctl reboot"}, Note: "Reboot at a convenient time to start the installed kernel."},
		Tags:     []string{"kernel", "reboot"},
		Evidence: map[string]any{"running": running, "installed": pending, "vulns": len(fixed), "kev": a.kev},
	}
}
