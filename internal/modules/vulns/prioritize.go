// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/procfs"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// prioritizer ranks vulnerabilities with KEV, EPSS and process context.
type prioritizer struct {
	ctx context.Context
	env *scan.Env
	fc  *feeds.Client
	r   *scan.Reporter

	kev       map[string]feeds.KEVEntry
	kevLoaded bool
	epss      map[string]float64
	procs     *procContext
}

func newPrioritizer(ctx context.Context, env *scan.Env, fc *feeds.Client, r *scan.Reporter) *prioritizer {
	return &prioritizer{ctx: ctx, env: env, fc: fc, r: r, epss: map[string]float64{}}
}

func (p *prioritizer) loadKEV() {
	if p.kevLoaded {
		return
	}
	p.kevLoaded = true
	kev, err := p.fc.KEV(p.ctx)
	if err != nil {
		if p.ctx.Err() != nil {
			return
		}
		p.r.Warn("CISA KEV unavailable, ranking without it: %v", err)
		return
	}
	p.kev = kev
	p.r.Debug("CISA KEV: %d known exploited vulnerabilities", len(kev))
}

// loadEPSS fetches EPSS scores for CVEs not looked up yet.
func (p *prioritizer) loadEPSS(groups [][]feeds.Vuln) {
	var need []string
	seen := map[string]bool{}
	for _, vs := range groups {
		for _, v := range vs {
			for _, c := range v.CVEs() {
				if _, ok := p.epss[c]; !ok && !seen[c] {
					seen[c] = true
					need = append(need, c)
				}
			}
		}
	}
	if len(need) == 0 {
		return
	}
	scores, err := p.fc.EPSS(p.ctx, need)
	if err != nil && p.ctx.Err() == nil {
		p.r.Warn("EPSS unavailable, ranking without it: %v", err)
	}
	for _, c := range need {
		p.epss[c] = scores[c] // missing scores count as 0
	}
}

// dedupe merges records describing the same CVE (e.g. DEBIAN-CVE-2024-1
// and CVE-2024-1), keeping the worst severity and a fixed version.
func dedupe(vs []feeds.Vuln, manager string) []feeds.Vuln {
	byKey := map[string]int{}
	var out []feeds.Vuln
	for _, v := range vs {
		key := v.ID
		if c := v.CVEs(); len(c) > 0 {
			key = c[0]
		}
		if i, ok := byKey[key]; ok {
			o := &out[i]
			if v.Severity > o.Severity {
				o.Severity = v.Severity
			}
			o.CVSS = max(o.CVSS, v.CVSS)
			if o.Fixed == "" || (v.Fixed != "" && inventory.Compare(manager, v.Fixed, o.Fixed) > 0) {
				if v.Fixed != "" {
					o.Fixed = v.Fixed
				}
			}
			if o.Summary == "" {
				o.Summary = v.Summary
			}
			o.Aliases = append(o.Aliases, v.ID)
			continue
		}
		byKey[key] = len(out)
		out = append(out, v)
	}
	return out
}

// displayID returns the CVE ID if there is one, else the record ID.
func displayID(v feeds.Vuln) string {
	if c := v.CVEs(); len(c) > 0 {
		return c[0]
	}
	return v.ID
}

// assessment is the ranking of one group of vulnerabilities.
type assessment struct {
	sev     finding.Severity
	tags    []string
	kev     []string
	epssMax float64
	top     feeds.Vuln
	fixed   string // highest fixed version over all vulns
	unfixed int    // vulns without a fixed version
	ordered []feeds.Vuln
}

func (p *prioritizer) vulnKEV(v feeds.Vuln) bool {
	for _, c := range v.CVEs() {
		if _, ok := p.kev[c]; ok {
			return true
		}
	}
	return false
}

func (p *prioritizer) vulnEPSS(v feeds.Vuln) float64 {
	m := 0.0
	for _, c := range v.CVEs() {
		m = max(m, p.epss[c])
	}
	return m
}

// assess ranks vulnerabilities with KEV and EPSS (no process context).
func (p *prioritizer) assess(vs []feeds.Vuln, manager string) assessment {
	p.loadKEV()
	a := assessment{}
	for _, v := range vs {
		sev := v.Severity
		if sev == finding.None {
			sev = finding.Medium
		}
		if p.vulnKEV(v) {
			a.kev = append(a.kev, displayID(v))
		}
		a.epssMax = max(a.epssMax, p.vulnEPSS(v))
		if sev > a.sev {
			a.sev = sev
		}
		if v.Fixed == "" {
			a.unfixed++
		} else if a.fixed == "" || inventory.Compare(manager, v.Fixed, a.fixed) > 0 {
			a.fixed = v.Fixed
		}
	}
	if a.sev == finding.None {
		a.sev = finding.Medium
	}
	a.ordered = slices.Clone(vs)
	sort.SliceStable(a.ordered, func(i, j int) bool {
		ki, kj := p.vulnKEV(a.ordered[i]), p.vulnKEV(a.ordered[j])
		if ki != kj {
			return ki
		}
		if a.ordered[i].Severity != a.ordered[j].Severity {
			return a.ordered[i].Severity > a.ordered[j].Severity
		}
		ei, ej := p.vulnEPSS(a.ordered[i]), p.vulnEPSS(a.ordered[j])
		if ei != ej {
			return ei > ej
		}
		return displayID(a.ordered[i]) > displayID(a.ordered[j])
	})
	if len(a.ordered) > 0 {
		a.top = a.ordered[0]
	}
	if len(a.kev) > 0 {
		a.sev = max(a.sev, finding.High)
		a.tags = append(a.tags, "kev")
	}
	if a.epssMax > 0 && a.epssMax >= p.env.Config.Vulns.EPSSThreshold {
		a.sev = a.sev.Raise(1)
		a.tags = append(a.tags, "epss")
	}
	if a.unfixed == len(vs) && len(vs) > 0 {
		a.tags = append(a.tags, "no-fix")
	}
	return a
}

// vulnLines renders one line per vulnerability, at most limit lines.
func (p *prioritizer) vulnLines(vs []feeds.Vuln, limit int) string {
	var b strings.Builder
	for i, v := range vs {
		if i == limit {
			fmt.Fprintf(&b, "... and %d more\n", len(vs)-limit)
			break
		}
		var meta []string
		meta = append(meta, v.Severity.String())
		if v.CVSS > 0 {
			meta = append(meta, "CVSS "+strconv.FormatFloat(v.CVSS, 'f', 1, 64))
		}
		if e := p.vulnEPSS(v); e > 0 {
			meta = append(meta, "EPSS "+strconv.FormatFloat(e, 'f', 3, 64))
		}
		if p.vulnKEV(v) {
			meta = append(meta, "KEV: actively exploited")
		}
		fix := "no fix yet"
		if v.Fixed != "" {
			fix = "fixed in " + v.Fixed
		}
		line := fmt.Sprintf("%s (%s), %s", displayID(v), strings.Join(meta, ", "), fix)
		if v.Summary != "" {
			line += ": " + v.Summary
		}
		b.WriteString(line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// titleFor renders "name version: CVE-X (+N more)".
func titleFor(name, version string, a assessment, n int) string {
	t := fmt.Sprintf("%s %s: %s", name, version, displayID(a.top))
	if n > 1 {
		t += fmt.Sprintf(" (+%d more)", n-1)
	}
	return t
}

// procContext maps packages to running and publicly listening processes.
type procContext struct {
	ok        bool
	running   map[string]bool     // package -> loaded by a process
	listening map[string][]string // package -> public addresses of processes using it
}

// exemptFromDowngrade are packages whose vulnerabilities matter even when
// nothing is running from them right now: the kernel, setuid tools and the
// login and authentication stack.
var exemptPrefixes = []string{
	"linux-image", "linux-modules", "linux-headers", "kernel", "linux",
	"sudo", "polkit", "policykit", "pkexec", "shadow", "passwd", "login",
	"util-linux", "openssh", "pam", "libpam", "glibc", "libc6", "libc-bin", "musl",
	"systemd", "dbus", "firmware", "intel-microcode", "amd64-microcode", "microcode",
	"grub", "shim", "openssl", "libssl", "ca-certificates",
}

func exempt(names ...string) bool {
	for _, n := range names {
		for _, p := range exemptPrefixes {
			if n == p || strings.HasPrefix(n, p+"-") || strings.HasPrefix(n, p) && len(p) > 4 {
				return true
			}
		}
	}
	return false
}

// context builds the process context once.
func (p *prioritizer) context() *procContext {
	if p.procs != nil {
		return p.procs
	}
	p.procs = &procContext{running: map[string]bool{}, listening: map[string][]string{}}
	snap, err := procfs.Shared(p.ctx, p.env)
	if err != nil || snap == nil || len(snap.Processes) == 0 {
		p.r.Debug("no process information, skipping runtime context")
		return p.procs
	}
	owners, err := inventory.FileOwners(p.ctx, p.env)
	if err != nil || owners.Len() == 0 {
		p.r.Debug("no file ownership data, skipping runtime context")
		return p.procs
	}
	pkgsOf := map[int][]string{}
	for _, pr := range snap.Processes {
		files := []string{}
		if pr.Exe != "" {
			files = append(files, pr.Exe)
		}
		if maps, err := procfs.Mappings(p.env.FS, pr.PID); err == nil {
			for _, m := range maps {
				files = append(files, m.Path)
			}
		}
		seen := map[string]bool{}
		for _, f := range files {
			if pkg, ok := owners.Owner(f); ok && !seen[pkg] {
				seen[pkg] = true
				p.procs.running[pkg] = true
				pkgsOf[pr.PID] = append(pkgsOf[pr.PID], pkg)
			}
		}
	}
	for _, s := range snap.Listening() {
		if !s.Public() {
			continue
		}
		addr := net.JoinHostPort(s.LocalIP.String(), strconv.Itoa(s.LocalPort))
		if s.LocalIP.IsUnspecified() && s.LocalIP.To4() != nil {
			addr = "0.0.0.0:" + strconv.Itoa(s.LocalPort)
		}
		for _, pid := range s.PIDs {
			for _, pkg := range pkgsOf[pid] {
				if !slices.Contains(p.procs.listening[pkg], addr) {
					p.procs.listening[pkg] = append(p.procs.listening[pkg], addr)
				}
			}
		}
	}
	p.procs.ok = len(p.procs.running) > 0
	return p.procs
}

// applyContext adjusts an assessment for OS packages with process context.
// It returns a short context note for the title.
func (p *prioritizer) applyContext(a *assessment, binaries []string, source string) string {
	pc := p.context()
	if !pc.ok {
		return ""
	}
	var addrs []string
	running := false
	for _, b := range binaries {
		if pc.running[b] {
			running = true
		}
		for _, ad := range pc.listening[b] {
			if !slices.Contains(addrs, ad) {
				addrs = append(addrs, ad)
			}
		}
	}
	sort.Strings(addrs)
	switch {
	case len(addrs) > 0:
		a.tags = append(a.tags, "listening")
		if a.sev >= finding.High {
			a.sev = finding.Critical
		}
		return "listening on " + addrs[0]
	case running:
		a.tags = append(a.tags, "running")
	default:
		a.tags = append(a.tags, "not-running")
		if len(a.kev) == 0 && !exempt(append(binaries, source)...) {
			a.sev = finding.Low
		}
	}
	return ""
}
