// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"context"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// depManager maps an OSV app ecosystem to the comparison rules used for
// picking the highest fixed version.
func depManager(eco string) string { return "semver:" + eco }

func checkAppDependencies(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, p *prioritizer) {
	r.AddTotal(1)
	deps, err := inventory.AppDependencies(ctx, env)
	if err != nil {
		r.Error(fmt.Errorf("app dependencies: %w", err))
		r.Done()
		return
	}
	if len(env.Opts.Targets) > 0 {
		deps = slices.DeleteFunc(deps, func(d inventory.Dependency) bool { return !env.Opts.MatchesTarget(d.Name) })
	}
	if len(deps) == 0 {
		r.Debug("no lock files with dependencies found")
		r.Done()
		return
	}
	files := map[string]bool{}
	queries := make([]feeds.Package, len(deps))
	for i, d := range deps {
		queries[i] = feeds.Package{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version}
		files[d.File] = true
	}
	res, err := fc.OSV(ctx, queries)
	if err != nil {
		r.Error(feedError("OSV.dev lookup for app dependencies", err))
		r.Done()
		return
	}
	r.Info("OSV: %d dependencies in %d lock %s checked", len(deps), len(files), plural(len(files), "file", "files"))
	type hit struct {
		dep   inventory.Dependency
		vulns []feeds.Vuln
	}
	var hits []hit
	for i, d := range deps {
		vs := dedupe(res[i], depManager(d.Ecosystem))
		if env.Config.Vulns.IgnoreUnfixed {
			vs = slices.DeleteFunc(vs, func(v feeds.Vuln) bool { return v.Fixed == "" })
		}
		if len(vs) > 0 {
			hits = append(hits, hit{d, vs})
		}
	}
	if len(hits) == 0 {
		r.Pass("deps.vulnerable", fmt.Sprintf("%d app dependencies, no known vulnerabilities", len(deps)))
		return
	}
	all := make([][]feeds.Vuln, 0, len(hits))
	for _, h := range hits {
		all = append(all, h.vulns)
	}
	p.loadEPSS(all)
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].dep.File != hits[j].dep.File {
			return hits[i].dep.File < hits[j].dep.File
		}
		return hits[i].dep.Name < hits[j].dep.Name
	})
	r.AddTotal(len(hits) - 1)
	for _, h := range hits {
		r.Find(depFinding(p, h.dep, h.vulns))
	}
}

func depFinding(p *prioritizer, d inventory.Dependency, vs []feeds.Vuln) finding.Finding {
	a := p.assess(vs, depManager(d.Ecosystem))
	title := titleFor(d.Name, d.Version, a, len(a.ordered))
	if len(a.kev) > 0 {
		title += " (KEV)"
	}
	title += " in " + d.File

	var b strings.Builder
	fmt.Fprintf(&b, "%s dependency %s %s from %s has %d known %s.\n\n", d.Ecosystem, d.Name, d.Version, d.File,
		len(a.ordered), plural(len(a.ordered), "vulnerability", "vulnerabilities"))
	b.WriteString(p.vulnLines(a.ordered, 15))

	fix := &finding.Fix{}
	dir := path.Dir(d.File)
	if a.fixed != "" {
		fix.Note = fmt.Sprintf("Update %s to %s or later in %s, then rebuild and redeploy the application.", d.Name, a.fixed, d.File)
		switch d.Ecosystem {
		case "npm":
			fix.Commands = []string{fmt.Sprintf("cd %s && npm install %s@%s", dir, d.Name, a.fixed)}
		case "PyPI":
			fix.Commands = []string{fmt.Sprintf("pip install '%s>=%s'", d.Name, a.fixed)}
			fix.Note += " Pin the new version in requirements.txt."
		case "Go":
			fix.Commands = []string{fmt.Sprintf("cd %s && go get %s@%s && go mod tidy", dir, d.Name, a.fixed)}
		case "crates.io":
			fix.Commands = []string{fmt.Sprintf("cd %s && cargo update -p %s --precise %s", dir, d.Name, strings.TrimPrefix(a.fixed, "v"))}
		}
	} else {
		fix.Note = "No fixed version is published yet. Check the advisories for workarounds."
	}
	ids := []string{}
	for _, v := range a.ordered {
		ids = append(ids, displayID(v))
	}
	refs := []string{}
	for i, v := range a.ordered {
		if i == 5 {
			break
		}
		refs = append(refs, "https://osv.dev/vulnerability/"+v.ID)
	}
	ev := map[string]any{"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version, "file": d.File, "vulns": ids}
	if a.fixed != "" {
		ev["fixed"] = a.fixed
	}
	if len(a.kev) > 0 {
		ev["kev"] = a.kev
	}
	return finding.Finding{
		Check:      "dependency.vulnerable",
		Subject:    d.File + ":" + d.Name,
		Severity:   a.sev,
		Title:      title,
		Detail:     b.String(),
		Fix:        fix,
		Tags:       a.tags,
		Evidence:   ev,
		References: refs,
	}
}
