// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// pkgGroup is one source package and the binary packages built from it.
type pkgGroup struct {
	source   string
	version  string
	manager  string
	binaries []string
	vulns    []feeds.Vuln
}

// groupBySource groups installed packages by source package and version.
func groupBySource(pkgs []inventory.Package) []*pkgGroup {
	byKey := map[string]*pkgGroup{}
	var out []*pkgGroup
	for _, p := range pkgs {
		src, ver := p.SourceName, p.SourceVersion
		if src == "" {
			src = p.Name
		}
		if ver == "" {
			ver = p.Version
		}
		key := src + "\x00" + ver
		g, ok := byKey[key]
		if !ok {
			g = &pkgGroup{source: src, version: ver, manager: p.Manager}
			byKey[key] = g
			out = append(out, g)
		}
		if !slices.Contains(g.binaries, p.Name) {
			g.binaries = append(g.binaries, p.Name)
		}
	}
	return out
}

func checkOSPackages(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, p *prioritizer) {
	r.AddTotal(1)
	pkgs, err := inventory.OSPackages(ctx, env)
	if err != nil {
		r.Error(fmt.Errorf("package inventory: %w", err))
		r.Done()
		return
	}
	if len(env.Opts.Targets) > 0 {
		var keep []inventory.Package
		for _, pk := range pkgs {
			if env.Opts.MatchesTarget(pk.Name) || env.Opts.MatchesTarget(pk.SourceName) {
				keep = append(keep, pk)
			}
		}
		pkgs = keep
	}
	pkgs, droppedKernels := dropInactiveKernels(pkgs, env.Host.Kernel)
	if n := kernelVersions(droppedKernels); n > 0 {
		r.Info("skipping %d installed kernel version(s) that are not running (%s is)", n, strings.TrimSpace(env.Host.Kernel))
	}
	if len(pkgs) == 0 {
		r.Info("no installed packages to check")
		r.Done()
		return
	}
	manager := pkgs[0].Manager
	groups, pendingKernel := splitKernelGroups(groupBySource(pkgs), droppedKernels)
	switch {
	case env.Host.OS.Family == host.FamilyArch || manager == "pacman":
		if err := matchArch(ctx, fc, groups); err != nil {
			r.Error(feedError("Arch security tracker", err))
			r.Done()
			return
		}
		r.Info("security.archlinux.org: %d packages checked", len(pkgs))
	case pkgs[0].Ecosystem != "":
		if err := matchOSV(ctx, fc, groups, pkgs[0].Ecosystem); err != nil {
			r.Error(feedError("OSV.dev lookup", err))
			r.Done()
			return
		}
		r.Info("OSV: %d packages checked (%s)", len(pkgs), pkgs[0].Ecosystem)
	default:
		r.Warn("no vulnerability data source for %s; package vulnerabilities not checked", orUnknown(env.Host.OS.PrettyName, env.Host.OS.ID))
		r.Done()
		return
	}

	var vulnerable []*pkgGroup
	var reboot []finding.Finding
	unfixedPkgs := 0
	for _, g := range groups {
		g.vulns = dedupe(g.vulns, g.manager)
		if isKernelGroup(g) {
			if fixed := splitRebootFixed(g, pendingKernel); len(fixed) > 0 && len(reboot) == 0 {
				reboot = append(reboot, rebootFinding(g.version, pendingKernel, fixed, p, g.manager))
			}
		}
		if env.Config.Vulns.IgnoreUnfixed {
			n := len(g.vulns)
			g.vulns = slices.DeleteFunc(g.vulns, func(v feeds.Vuln) bool { return v.Fixed == "" })
			if n > 0 && len(g.vulns) == 0 {
				unfixedPkgs++
			}
		}
		if len(g.vulns) > 0 {
			vulnerable = append(vulnerable, g)
		}
	}
	if unfixedPkgs > 0 {
		r.Info("%d packages only have vulnerabilities without a fix yet; not reported (set vulns.ignore_unfixed = false to see them)", unfixedPkgs)
	}
	for _, f := range reboot {
		r.AddTotal(1)
		r.Find(f)
	}
	if len(vulnerable) == 0 {
		r.Pass("os.packages", fmt.Sprintf("%d installed packages, no known vulnerabilities", len(pkgs)))
		return
	}
	all := make([][]feeds.Vuln, 0, len(vulnerable))
	for _, g := range vulnerable {
		all = append(all, g.vulns)
	}
	p.loadEPSS(all)
	r.AddTotal(len(vulnerable) - 1)
	sort.Slice(vulnerable, func(i, j int) bool { return vulnerable[i].source < vulnerable[j].source })
	for _, g := range vulnerable {
		r.Find(osFinding(env, p, g))
	}
}

func orUnknown(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return "this distribution"
}

// matchOSV looks up every source package in OSV.
func matchOSV(ctx context.Context, fc *feeds.Client, groups []*pkgGroup, eco string) error {
	var queries []feeds.Package
	var owner []*pkgGroup
	for _, g := range groups {
		for _, e := range inventory.EcosystemVariants(eco) {
			queries = append(queries, feeds.Package{Ecosystem: e, Name: g.source, Version: g.version})
			owner = append(owner, g)
		}
	}
	res, err := fc.OSV(ctx, queries)
	if err != nil {
		return err
	}
	for i, vs := range res {
		if i < len(owner) {
			owner[i].vulns = append(owner[i].vulns, vs...)
		}
	}
	return nil
}

// matchArch matches installed packages against Arch advisory groups.
func matchArch(ctx context.Context, fc *feeds.Client, groups []*pkgGroup) error {
	issues, err := fc.Arch(ctx)
	if err != nil {
		return err
	}
	byPkg := map[string][]feeds.ArchIssue{}
	for _, is := range issues {
		for _, n := range is.Packages {
			byPkg[n] = append(byPkg[n], is)
		}
	}
	for _, g := range groups {
		for _, bin := range g.binaries {
			for _, is := range byPkg[bin] {
				if v, ok := ArchAffected(is, g.version); ok {
					g.vulns = append(g.vulns, v)
				}
			}
		}
	}
	return nil
}

// ArchAffected reports whether an installed version is affected by an
// Arch advisory group and converts it to a Vuln.
func ArchAffected(is feeds.ArchIssue, installed string) (feeds.Vuln, bool) {
	status := strings.ToLower(is.Status)
	if status == "not affected" || status == "rejected" {
		return feeds.Vuln{}, false
	}
	if is.Affected != "" && inventory.Compare("pacman", installed, is.Affected) < 0 {
		return feeds.Vuln{}, false
	}
	if is.Fixed != "" && inventory.Compare("pacman", installed, is.Fixed) >= 0 {
		return feeds.Vuln{}, false
	}
	sev := feeds.WordSeverity(is.Severity)
	return feeds.Vuln{
		ID:         is.Name,
		Aliases:    is.Issues,
		Summary:    is.Type,
		Severity:   sev,
		Fixed:      is.Fixed,
		References: []string{"https://security.archlinux.org/" + is.Name},
	}, true
}

// upgradeCommands returns the commands that update the given packages.
func upgradeCommands(manager string, names []string) []string {
	list := strings.Join(names, " ")
	switch manager {
	case "dpkg":
		return []string{"apt-get update", "apt-get install --only-upgrade " + list}
	case "rpm":
		return []string{"dnf upgrade " + list}
	case "apk":
		return []string{"apk update", "apk upgrade " + list}
	case "pacman":
		return []string{"pacman -Syu"}
	}
	return nil
}

func osFinding(env *scan.Env, p *prioritizer, g *pkgGroup) finding.Finding {
	a := p.assess(g.vulns, g.manager)
	note := p.applyContext(&a, g.binaries, g.source)
	// Most kernel CVEs need local access or a specific driver; with
	// thousands of them, CVSS alone would always say critical.
	if isKernelGroup(g) && len(a.kev) == 0 && a.sev > finding.High {
		a.sev = finding.High
	}

	title := titleFor(g.source, g.version, a, len(a.ordered))
	var ctxParts []string
	if len(a.kev) > 0 {
		ctxParts = append(ctxParts, "KEV")
	}
	if note != "" {
		ctxParts = append(ctxParts, note)
	}
	if len(ctxParts) > 0 {
		title += " (" + strings.Join(ctxParts, ", ") + ")"
	}

	var d strings.Builder
	fmt.Fprintf(&d, "%d known %s in %s %s", len(a.ordered), plural(len(a.ordered), "vulnerability", "vulnerabilities"), g.source, g.version)
	if len(g.binaries) > 1 || (len(g.binaries) == 1 && g.binaries[0] != g.source) {
		fmt.Fprintf(&d, " (installed as %s)", strings.Join(g.binaries, ", "))
	}
	d.WriteString(".\n")
	switch {
	case slices.Contains(a.tags, "listening"):
		d.WriteString("A process using this package listens on a public address.\n")
	case slices.Contains(a.tags, "running"):
		d.WriteString("A running process uses this package.\n")
	case slices.Contains(a.tags, "not-running"):
		d.WriteString("No running process uses this package right now.\n")
	}
	if g.manager == "pacman" {
		d.WriteString("Arch does not support partial upgrades: update the whole system.\n")
	}
	d.WriteString("\n" + p.vulnLines(a.ordered, 20))

	fix := &finding.Fix{Commands: upgradeCommands(g.manager, g.binaries)}
	switch {
	case a.fixed != "" && a.unfixed == 0:
		fix.Note = "Upgrade to " + a.fixed + " or later."
	case a.fixed != "":
		fix.Note = fmt.Sprintf("Upgrading to %s fixes some of them; %d have no fix yet.", a.fixed, a.unfixed)
	default:
		fix.Note = "No fixed version is available yet. Mitigate (disable or restrict the affected service) or accept the risk until a fix ships."
		fix.Commands = nil
	}
	if slices.Contains(a.tags, "running") || slices.Contains(a.tags, "listening") {
		fix.Note += " Restart the services using it afterwards (needrestart or checkrestart lists them)."
	}

	cves := []string{}
	for _, v := range a.ordered {
		cves = append(cves, displayID(v))
	}
	ev := map[string]any{
		"package":  g.source,
		"version":  g.version,
		"binaries": g.binaries,
		"vulns":    cves,
	}
	if a.fixed != "" {
		ev["fixed"] = a.fixed
	}
	if len(a.kev) > 0 {
		ev["kev"] = a.kev
	}
	if a.epssMax > 0 {
		ev["epss_max"] = a.epssMax
	}
	if pc := p.context(); pc.ok {
		var addrs []string
		for _, b := range g.binaries {
			addrs = append(addrs, pc.listening[b]...)
		}
		if len(addrs) > 0 {
			ev["listening"] = addrs
		}
	}
	return finding.Finding{
		Check:      "package.vulnerable",
		Subject:    g.source,
		Severity:   a.sev,
		Title:      title,
		Detail:     d.String(),
		Fix:        fix,
		Tags:       a.tags,
		Evidence:   ev,
		References: references(env.Host.OS, a.ordered),
	}
}

// references lists tracker links for the top vulnerabilities.
func references(o host.OS, vs []feeds.Vuln) []string {
	var out []string
	for i, v := range vs {
		if i == 5 {
			break
		}
		id := displayID(v)
		switch {
		case strings.HasPrefix(id, "CVE-") && o.ID == "debian":
			out = append(out, "https://security-tracker.debian.org/tracker/"+id)
		case strings.HasPrefix(id, "CVE-") && o.ID == "ubuntu":
			out = append(out, "https://ubuntu.com/security/"+id)
		case strings.HasPrefix(id, "AVG-"):
			out = append(out, "https://security.archlinux.org/"+id)
		default:
			out = append(out, "https://osv.dev/vulnerability/"+v.ID)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
