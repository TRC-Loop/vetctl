// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// imageHit is one vulnerable package or dependency inside an image.
type imageHit struct {
	name, version, manager string
	vulns                  []feeds.Vuln
	a                      assessment
}

func checkImages(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, p *prioritizer) {
	r.AddTotal(1)
	invs, err := inventory.DockerImages(ctx, env)
	if errors.Is(err, docker.ErrUnavailable) {
		r.Debug("docker not available, skipping image scan")
		r.Done()
		return
	}
	if err != nil {
		r.Error(fmt.Errorf("docker image inventory: %w", err))
		r.Done()
		return
	}
	if len(invs) == 0 {
		r.Info("docker: no images to scan")
		r.Done()
		return
	}
	r.AddTotal(len(invs) - 1)
	for _, inv := range invs {
		if ctx.Err() != nil {
			return
		}
		if f, ok := imageFinding(ctx, env, r, fc, p, inv); ok {
			r.Find(f)
		} else {
			r.Pass("image.vulnerable", "image "+inv.Image+": no known vulnerable packages")
		}
	}
}

// imageFinding returns one finding summarizing an image, if it has any
// vulnerable packages.
func imageFinding(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, p *prioritizer, inv inventory.ImageInventory) (finding.Finding, bool) {
	if inv.Note != "" {
		r.Warn("image %s: %s", inv.Image, inv.Note)
	}
	var queries []feeds.Package
	type ref struct{ name, version, manager string }
	var refs []ref
	for _, g := range groupBySource(inv.Packages) {
		if len(inv.Packages) == 0 || inv.Packages[0].Ecosystem == "" {
			break
		}
		for _, e := range inventory.EcosystemVariants(inv.Packages[0].Ecosystem) {
			queries = append(queries, feeds.Package{Ecosystem: e, Name: g.source, Version: g.version})
			refs = append(refs, ref{g.source, g.version, g.manager})
		}
	}
	for _, d := range inv.Dependencies {
		queries = append(queries, feeds.Package{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version})
		refs = append(refs, ref{d.Name, d.Version, depManager(d.Ecosystem)})
	}
	if len(queries) == 0 {
		return finding.Finding{}, false
	}
	res, err := fc.OSV(ctx, queries)
	if err != nil {
		r.Error(feedError("OSV.dev lookup for image "+inv.Image, err))
		return finding.Finding{}, false
	}
	byKey := map[string]*imageHit{}
	var hits []*imageHit
	for i, vs := range res {
		if len(vs) == 0 || i >= len(refs) {
			continue
		}
		k := refs[i].name + "@" + refs[i].version
		h, ok := byKey[k]
		if !ok {
			h = &imageHit{name: refs[i].name, version: refs[i].version, manager: refs[i].manager}
			byKey[k] = h
			hits = append(hits, h)
		}
		h.vulns = append(h.vulns, vs...)
	}
	if len(hits) == 0 {
		return finding.Finding{}, false
	}
	all := [][]feeds.Vuln{}
	for _, h := range hits {
		h.vulns = dedupe(h.vulns, h.manager)
		all = append(all, h.vulns)
	}
	p.loadEPSS(all)
	sev := finding.Low
	total := 0
	var tags []string
	for _, h := range hits {
		h.a = p.assess(h.vulns, h.manager)
		total += len(h.vulns)
		sev = max(sev, h.a.sev)
		for _, t := range h.a.tags {
			if (t == "kev" || t == "epss") && !contains(tags, t) {
				tags = append(tags, t)
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].a.sev != hits[j].a.sev {
			return hits[i].a.sev > hits[j].a.sev
		}
		return hits[i].name < hits[j].name
	})
	var b strings.Builder
	fmt.Fprintf(&b, "Image %s", inv.Image)
	if inv.Distro != "" {
		fmt.Fprintf(&b, " (%s)", inv.Distro)
	}
	fmt.Fprintf(&b, " contains %d vulnerable %s with %d known vulnerabilities.\n\n", len(hits), plural(len(hits), "package", "packages"), total)
	for i, h := range hits {
		if i == 25 {
			fmt.Fprintf(&b, "... and %d more packages\n", len(hits)-25)
			break
		}
		line := fmt.Sprintf("%s %s %s: %s", h.a.sev.Upper(), h.name, h.version, displayID(h.a.top))
		if n := len(h.vulns); n > 1 {
			line += fmt.Sprintf(" (+%d more)", n-1)
		}
		if h.a.fixed != "" {
			line += ", fixed in " + h.a.fixed
		}
		b.WriteString(line + "\n")
	}
	title := fmt.Sprintf("image %s: %d vulnerable %s", inv.Image, len(hits), plural(len(hits), "package", "packages"))
	if contains(tags, "kev") {
		title += " (KEV)"
	}
	pkgs := []string{}
	for _, h := range hits {
		pkgs = append(pkgs, h.name+" "+h.version)
	}
	return finding.Finding{
		Check:    "image.vulnerable",
		Subject:  inv.Image,
		Severity: sev,
		Title:    title,
		Detail:   strings.TrimRight(b.String(), "\n"),
		Fix: &finding.Fix{
			Note: "Pull a newer image and recreate the containers that use it. For images you build yourself, rebuild on an updated base image.",
			Commands: []string{
				"docker pull " + inv.Image,
				"docker compose up -d  # in the project directory, or recreate the container",
			},
		},
		Tags:     tags,
		Evidence: map[string]any{"image": inv.Image, "image_id": inv.ImageID, "distro": inv.Distro, "packages": pkgs, "vulns": total},
	}, true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
