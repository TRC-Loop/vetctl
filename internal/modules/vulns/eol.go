// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// osProducts maps os-release IDs to endoflife.date products (first wins,
// later names are fallbacks for renamed products).
var osProducts = map[string][]string{
	"debian":        {"debian"},
	"ubuntu":        {"ubuntu"},
	"rhel":          {"rhel"},
	"almalinux":     {"almalinux"},
	"rocky":         {"rocky-linux"},
	"centos":        {"centos"},
	"fedora":        {"fedora"},
	"alpine":        {"alpine-linux", "alpine"},
	"amzn":          {"amazon-linux"},
	"ol":            {"oracle-linux"},
	"opensuse-leap": {"opensuse"},
	"sles":          {"sles"},
	"linuxmint":     {"linuxmint"},
}

// runtime describes how to find a language runtime's version.
type runtime struct {
	name    string   // config name in vulns.runtimes
	product string   // endoflife.date product
	cmd     []string // version command
	parts   int      // version components that form the cycle (1 = major)
}

var runtimes = []runtime{
	{"python", "python", []string{"python3", "--version"}, 2},
	{"nodejs", "nodejs", []string{"node", "--version"}, 1},
	{"php", "php", []string{"php", "-v"}, 2},
	{"go", "go", []string{"go", "version"}, 2},
	{"ruby", "ruby", []string{"ruby", "-v"}, 2},
	{"java", "eclipse-temurin", []string{"java", "-version"}, 1},
}

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

// ParseRuntimeVersion extracts the first dotted version from command output.
func ParseRuntimeVersion(out string) string {
	m := versionRe.FindString(out)
	// java -version prints "1.8.0_392" for Java 8
	isJava := strings.Contains(out, "java") || strings.Contains(out, "openjdk")
	if isJava && strings.HasPrefix(m, "1.") {
		parts := strings.Split(m, ".")
		if len(parts) > 1 {
			return parts[1] + ".0"
		}
	}
	return m
}

// cycleCandidates returns cycle names to try: exact, major.minor, major.
func cycleCandidates(version string, parts int) []string {
	f := strings.Split(version, ".")
	var out []string
	add := func(s string) {
		for _, x := range out {
			if x == s {
				return
			}
		}
		out = append(out, s)
	}
	if parts >= 2 && len(f) >= 2 {
		add(f[0] + "." + f[1])
	}
	if parts == 0 {
		add(version)
		if len(f) >= 2 {
			add(f[0] + "." + f[1])
		}
	}
	if len(f) >= 1 && f[0] != "" {
		add(f[0])
	}
	return out
}

// findCycle returns the matching cycle.
func findCycle(cycles []feeds.Cycle, candidates []string) (feeds.Cycle, bool) {
	for _, c := range candidates {
		for _, cy := range cycles {
			if cy.Cycle == c {
				return cy, true
			}
		}
	}
	return feeds.Cycle{}, false
}

// eolStatus judges a cycle at now.
func eolStatus(cy feeds.Cycle, now time.Time, warn time.Duration) (finding.Severity, string) {
	switch {
	case cy.EOL != nil && !cy.EOL.After(now):
		return finding.High, "end of life since " + cy.EOL.Format("2006-01-02")
	case cy.EOL == nil && cy.IsEOL:
		return finding.High, "end of life"
	case cy.EOL != nil && warn > 0 && cy.EOL.Sub(now) <= warn:
		return finding.Medium, "reaches end of life on " + cy.EOL.Format("2006-01-02")
	}
	if cy.EOL != nil {
		return finding.None, "supported until " + cy.EOL.Format("2006-01-02")
	}
	return finding.None, "supported"
}

func checkEOL(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client) {
	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	warn := env.Config.Vulns.EOLWarn.Duration
	if len(env.Opts.Targets) == 0 {
		checkOSEOL(ctx, env, r, fc, now, warn)
	}
	for _, rt := range runtimes {
		if !contains(env.Config.Vulns.Runtimes, rt.name) {
			continue
		}
		if len(env.Opts.Targets) > 0 && !env.Opts.Wants(rt.name, rt.cmd[0]) {
			continue
		}
		if _, ok := env.Run.LookPath(rt.cmd[0]); !ok {
			continue
		}
		checkRuntimeEOL(ctx, env, r, fc, rt, now, warn)
	}
}

func lookupCycles(ctx context.Context, fc *feeds.Client, products []string) ([]feeds.Cycle, string, error) {
	var lastErr error
	for _, p := range products {
		cs, err := fc.EOL(ctx, p)
		if err == nil && len(cs) > 0 {
			return cs, p, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return nil, "", lastErr
}

func checkOSEOL(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, now time.Time, warn time.Duration) {
	o := env.Host.OS
	products, ok := osProducts[o.ID]
	if !ok || o.VersionID == "" {
		if o.ID != "arch" && o.ID != "" {
			r.Debug("no end-of-life data for %s", o.ID)
		}
		return
	}
	r.AddTotal(1)
	cycles, product, err := lookupCycles(ctx, fc, products)
	if err != nil || len(cycles) == 0 {
		if err != nil {
			r.Error(feedError("endoflife.date", err))
		}
		r.Done()
		return
	}
	cy, ok := findCycle(cycles, cycleCandidates(o.VersionID, 0))
	if !ok {
		r.Debug("endoflife.date has no cycle for %s %s", o.ID, o.VersionID)
		r.Done()
		return
	}
	name := o.PrettyName
	if name == "" {
		name = o.ID + " " + o.VersionID
	}
	sev, status := eolStatus(cy, now, warn)
	if sev == finding.None {
		r.Pass("os.eol", name+" is "+status)
		return
	}
	latest := latestCycle(cycles)
	note := "Upgrade to a supported release"
	if latest != "" {
		note += " (latest: " + latest + ")"
	}
	r.Find(finding.Finding{
		Check:      "os.eol",
		Subject:    o.ID + " " + cy.Cycle,
		Severity:   sev,
		Title:      fmt.Sprintf("%s %s", name, status),
		Detail:     fmt.Sprintf("%s (release cycle %s) %s. After end of life the distribution no longer publishes security updates, so new vulnerabilities stay unfixed.", name, cy.Cycle, status),
		Fix:        &finding.Fix{Note: note + ". Plan the upgrade or migrate to a new server."},
		References: []string{"https://endoflife.date/" + product},
		Evidence:   map[string]any{"product": product, "cycle": cy.Cycle, "eol": eolString(cy)},
	})
}

func checkRuntimeEOL(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, rt runtime, now time.Time, warn time.Duration) {
	res, err := env.Run.Run(ctx, rt.cmd[0], rt.cmd[1:]...)
	if err != nil {
		return
	}
	version := ParseRuntimeVersion(string(res.Stdout) + "\n" + string(res.Stderr))
	if version == "" {
		r.Debug("%s: could not parse version", rt.name)
		return
	}
	r.AddTotal(1)
	cycles, product, err := lookupCycles(ctx, fc, []string{rt.product})
	if err != nil || len(cycles) == 0 {
		if err != nil {
			r.Error(feedError("endoflife.date "+rt.product, err))
		}
		r.Done()
		return
	}
	cy, ok := findCycle(cycles, cycleCandidates(version, rt.parts))
	if !ok {
		r.Debug("endoflife.date has no cycle for %s %s", rt.name, version)
		r.Done()
		return
	}
	sev, status := eolStatus(cy, now, warn)
	label := fmt.Sprintf("%s %s", rt.name, version)
	if sev == finding.None {
		r.Pass("runtime.eol", label+" is "+status)
		return
	}
	latest := latestCycle(cycles)
	note := fmt.Sprintf("Upgrade %s to a supported release", rt.name)
	if latest != "" {
		note += " (latest: " + latest + ")"
	}
	r.Find(finding.Finding{
		Check:      "runtime.eol",
		Subject:    rt.name + " " + cy.Cycle,
		Severity:   sev,
		Title:      fmt.Sprintf("%s %s", label, status),
		Detail:     fmt.Sprintf("The %s runtime found via `%s` is version %s (cycle %s), which %s. It no longer receives security fixes upstream; distribution packages may still carry backports.", rt.name, strings.Join(rt.cmd, " "), version, cy.Cycle, status),
		Fix:        &finding.Fix{Note: note + "."},
		References: []string{"https://endoflife.date/" + product},
		Evidence:   map[string]any{"product": product, "cycle": cy.Cycle, "version": version, "eol": eolString(cy)},
	})
}

func eolString(cy feeds.Cycle) string {
	if cy.EOL != nil {
		return cy.EOL.Format("2006-01-02")
	}
	if cy.IsEOL {
		return "true"
	}
	return "false"
}

// latestCycle returns the first (newest) cycle name; endoflife.date lists
// cycles newest first.
func latestCycle(cycles []feeds.Cycle) string {
	if len(cycles) == 0 {
		return ""
	}
	return cycles[0].Cycle
}
