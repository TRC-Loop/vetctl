// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"slices"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

func testPrioritizer(kev []string, epss map[string]float64) *prioritizer {
	cfg := config.Default()
	p := &prioritizer{env: &scan.Env{Config: cfg}, kevLoaded: true, kev: map[string]feeds.KEVEntry{}, epss: epss}
	for _, c := range kev {
		p.kev[c] = feeds.KEVEntry{CVE: c}
	}
	if p.epss == nil {
		p.epss = map[string]float64{}
	}
	return p
}

func TestGroupBySource(t *testing.T) {
	gs := groupBySource([]inventory.Package{
		{Name: "libssl3", Version: "3.0.13-1", SourceName: "openssl", SourceVersion: "3.0.13-1", Manager: "dpkg"},
		{Name: "openssl", Version: "3.0.13-1", SourceName: "openssl", SourceVersion: "3.0.13-1", Manager: "dpkg"},
		{Name: "curl", Version: "8.5.0", Manager: "dpkg"},
	})
	if len(gs) != 2 || gs[0].source != "openssl" || len(gs[0].binaries) != 2 || gs[1].source != "curl" {
		t.Fatalf("groups = %+v %+v", gs[0], gs[1])
	}
}

func TestDedupe(t *testing.T) {
	vs := dedupe([]feeds.Vuln{
		{ID: "DEBIAN-CVE-2024-1001", Severity: finding.Medium},
		{ID: "CVE-2024-1001", Severity: finding.High, Fixed: "1.2-1"},
		{ID: "DSA-1", Aliases: []string{"CVE-2024-2002"}, Severity: finding.Low},
	}, "dpkg")
	if len(vs) != 2 || vs[0].Severity != finding.High || vs[0].Fixed != "1.2-1" {
		t.Fatalf("got %+v", vs)
	}
}

func TestAssess(t *testing.T) {
	vs := []feeds.Vuln{
		{ID: "CVE-2024-1001", Severity: finding.Medium, Fixed: "1.1"},
		{ID: "CVE-2024-2002", Severity: finding.Low},
	}
	a := testPrioritizer([]string{"CVE-2024-2002"}, nil).assess(vs, "dpkg")
	if a.sev != finding.High || !slices.Contains(a.tags, "kev") || displayID(a.top) != "CVE-2024-2002" {
		t.Fatalf("kev: %+v", a)
	}
	if a.fixed != "1.1" || a.unfixed != 1 {
		t.Errorf("fixed = %q unfixed = %d", a.fixed, a.unfixed)
	}
	a = testPrioritizer(nil, map[string]float64{"CVE-2024-1001": 0.5}).assess(vs, "dpkg")
	if a.sev != finding.High || !slices.Contains(a.tags, "epss") {
		t.Fatalf("epss: %+v", a)
	}
	a = testPrioritizer(nil, nil).assess([]feeds.Vuln{{ID: "GHSA-x"}}, "dpkg")
	if a.sev != finding.Medium || !slices.Contains(a.tags, "no-fix") {
		t.Fatalf("unknown severity: %+v", a)
	}
}

func TestApplyContext(t *testing.T) {
	p := testPrioritizer(nil, nil)
	p.procs = &procContext{ok: true,
		running:   map[string]bool{"libssl3": true, "nginx": true},
		listening: map[string][]string{"nginx": {"0.0.0.0:443"}},
	}
	a := assessment{sev: finding.High}
	if note := p.applyContext(&a, []string{"nginx"}, "nginx"); a.sev != finding.Critical || note != "listening on 0.0.0.0:443" {
		t.Errorf("listening: sev %s note %q", a.sev, note)
	}
	a = assessment{sev: finding.High}
	p.applyContext(&a, []string{"imagemagick"}, "imagemagick")
	if a.sev != finding.Low || !slices.Contains(a.tags, "not-running") {
		t.Errorf("not running: %+v", a)
	}
	a = assessment{sev: finding.High}
	p.applyContext(&a, []string{"sudo"}, "sudo")
	if a.sev != finding.High {
		t.Errorf("sudo must not be downgraded: %s", a.sev)
	}
	a = assessment{sev: finding.High, kev: []string{"CVE-1"}}
	p.applyContext(&a, []string{"imagemagick"}, "imagemagick")
	if a.sev != finding.High {
		t.Errorf("KEV must not be downgraded: %s", a.sev)
	}
}

func TestArchAffected(t *testing.T) {
	is := feeds.ArchIssue{Name: "AVG-1", Status: "Fixed", Severity: "High", Affected: "1.0-1", Fixed: "1.2-1", Issues: []string{"CVE-2024-9009"}}
	if _, ok := ArchAffected(is, "1.2-1"); ok {
		t.Error("fixed version reported vulnerable")
	}
	v, ok := ArchAffected(is, "1.1-3")
	if !ok || v.Severity != finding.High || v.CVEs()[0] != "CVE-2024-9009" {
		t.Errorf("1.1-3: %+v %v", v, ok)
	}
	if _, ok := ArchAffected(is, "0.9-1"); ok {
		t.Error("older than affected reported vulnerable")
	}
	is.Status = "Not affected"
	if _, ok := ArchAffected(is, "1.1-3"); ok {
		t.Error("not affected reported vulnerable")
	}
}

func TestEOLHelpers(t *testing.T) {
	cases := map[string]string{
		"Python 3.11.2":                        "3.11.2",
		"v20.11.0":                             "20.11.0",
		"go version go1.22.1 linux/amd64":      "1.22.1",
		`openjdk version "1.8.0_392"`:          "8.0",
		`openjdk version "17.0.9" 2023-10-17`:  "17.0.9",
		"PHP 8.2.7 (cli) (built: Jun  9 2023)": "8.2.7",
	}
	for in, want := range cases {
		if got := ParseRuntimeVersion(in); got != want {
			t.Errorf("ParseRuntimeVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if c := cycleCandidates("3.20.3", 0); !slices.Equal(c, []string{"3.20.3", "3.20", "3"}) {
		t.Errorf("os candidates = %v", c)
	}
	if c := cycleCandidates("20.11.0", 1); !slices.Equal(c, []string{"20"}) {
		t.Errorf("node candidates = %v", c)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	past := now.AddDate(-1, 0, 0)
	soon := now.AddDate(0, 1, 0)
	later := now.AddDate(2, 0, 0)
	warn := 90 * 24 * time.Hour
	if s, _ := eolStatus(feeds.Cycle{EOL: &past}, now, warn); s != finding.High {
		t.Errorf("past: %s", s)
	}
	if s, _ := eolStatus(feeds.Cycle{EOL: &soon}, now, warn); s != finding.Medium {
		t.Errorf("soon: %s", s)
	}
	if s, _ := eolStatus(feeds.Cycle{EOL: &later}, now, warn); s != finding.None {
		t.Errorf("later: %s", s)
	}
	if s, _ := eolStatus(feeds.Cycle{IsEOL: true}, now, warn); s != finding.High {
		t.Errorf("bool eol: %s", s)
	}
}

func TestOSFinding(t *testing.T) {
	p := testPrioritizer([]string{"CVE-2024-1001"}, nil)
	p.procs = &procContext{ok: true, running: map[string]bool{"libssl3": true}, listening: map[string][]string{"libssl3": {"0.0.0.0:443"}}}
	env := &scan.Env{Config: config.Default()}
	env.Host.OS.ID = "debian"
	g := &pkgGroup{source: "openssl", version: "3.0.13-1", manager: "dpkg", binaries: []string{"libssl3", "openssl"},
		vulns: []feeds.Vuln{{ID: "CVE-2024-1001", Severity: finding.High, Fixed: "3.0.15-1"}, {ID: "CVE-2024-2002", Severity: finding.Low, Fixed: "3.0.14-1"}}}
	f := osFinding(env, p, g)
	if f.Severity != finding.Critical {
		t.Errorf("severity = %s", f.Severity)
	}
	want := "openssl 3.0.13-1: CVE-2024-1001 (+1 more) (KEV, listening on 0.0.0.0:443)"
	if f.Title != want {
		t.Errorf("title = %q, want %q", f.Title, want)
	}
	if f.Fix == nil || len(f.Fix.Commands) != 2 || f.Fix.Commands[1] != "apt-get install --only-upgrade libssl3 openssl" {
		t.Errorf("fix = %+v", f.Fix)
	}
	if f.References[0] != "https://security-tracker.debian.org/tracker/CVE-2024-1001" {
		t.Errorf("refs = %v", f.References)
	}
}
