// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package notify

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
)

// Prometheus writes the node_exporter textfile for rep when enabled.
func Prometheus(cfg config.Prometheus, rep *report.Report) error {
	if !cfg.Enabled || rep == nil {
		return nil
	}
	if cfg.TextfileDir == "" {
		return fmt.Errorf("prometheus.textfile_dir is empty")
	}
	path := filepath.Join(cfg.TextfileDir, "vetctl.prom")
	return report.AtomicWrite(path, []byte(Metrics(rep)), 0o644)
}

func escapeLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return strings.ReplaceAll(v, "\n", `\n`)
}

// Metrics renders the report in the Prometheus text exposition format.
func Metrics(rep *report.Report) string {
	var b strings.Builder
	metric := func(name, help, typ string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	host := escapeLabel(rep.Host.Hostname)

	metric("vetctl_findings", "Open (not accepted) findings by severity in the last scan.", "gauge")
	s := rep.Summary
	for _, sv := range []struct {
		sev finding.Severity
		n   int
	}{{finding.Critical, s.Critical}, {finding.High, s.High}, {finding.Medium, s.Medium}, {finding.Low, s.Low}} {
		fmt.Fprintf(&b, "vetctl_findings{host=\"%s\",severity=\"%s\"} %d\n", host, sv.sev, sv.n)
	}
	metric("vetctl_findings_accepted", "Findings whose risk was accepted.", "gauge")
	fmt.Fprintf(&b, "vetctl_findings_accepted{host=\"%s\"} %d\n", host, s.Accepted)
	metric("vetctl_findings_new", "Findings new since the previous scan.", "gauge")
	fmt.Fprintf(&b, "vetctl_findings_new{host=\"%s\"} %d\n", host, len(rep.Changes.New))
	metric("vetctl_findings_resolved", "Findings resolved since the previous scan.", "gauge")
	fmt.Fprintf(&b, "vetctl_findings_resolved{host=\"%s\"} %d\n", host, len(rep.Changes.Resolved))
	metric("vetctl_checks_passed", "Checks that passed in the last scan.", "gauge")
	fmt.Fprintf(&b, "vetctl_checks_passed{host=\"%s\"} %d\n", host, s.Passed)
	metric("vetctl_scan_duration_seconds", "Duration of the last scan.", "gauge")
	fmt.Fprintf(&b, "vetctl_scan_duration_seconds{host=\"%s\"} %.3f\n", host, float64(rep.DurationMS)/1000)
	metric("vetctl_scan_timestamp_seconds", "Unix time the last scan finished.", "gauge")
	fmt.Fprintf(&b, "vetctl_scan_timestamp_seconds{host=\"%s\"} %d\n", host, rep.FinishedAt.Unix())
	metric("vetctl_scan_errors", "Checks that could not run in the last scan.", "gauge")
	fmt.Fprintf(&b, "vetctl_scan_errors{host=\"%s\"} %d\n", host, len(rep.Errors))
	metric("vetctl_scan_partial", "1 if the last scan was limited to some modules or software.", "gauge")
	partial := 0
	if rep.Partial {
		partial = 1
	}
	fmt.Fprintf(&b, "vetctl_scan_partial{host=\"%s\"} %d\n", host, partial)

	metric("vetctl_module_findings", "Open findings per module in the last scan.", "gauge")
	perModule := map[string]int{}
	for _, m := range rep.Modules {
		perModule[m.Name] = 0
	}
	for _, f := range rep.Active() {
		perModule[f.Module]++
	}
	names := make([]string, 0, len(perModule))
	for n := range perModule {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "vetctl_module_findings{host=\"%s\",module=\"%s\"} %d\n", host, escapeLabel(n), perModule[n])
	}
	return b.String()
}
