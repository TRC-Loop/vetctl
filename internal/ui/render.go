// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ui

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
)

// ListOptions control the final list.
type ListOptions struct {
	Fix         bool // show fix commands inline
	AllFindings bool // also list passed checks
	ShowIDs     bool
	Accepted    bool // include accepted findings
}

// Findings writes the final findings list, sorted by module then severity.
func Findings(w io.Writer, s Style, fs []finding.Finding, passed []finding.Check, o ListOptions) {
	var list []finding.Finding
	for _, f := range fs {
		if f.Accepted == nil || o.Accepted {
			list = append(list, f)
		}
	}
	finding.Sort(list)
	if len(list) == 0 && !(o.AllFindings && len(passed) > 0) {
		return
	}
	fmt.Fprintln(w, s.Bold("Findings"))
	for _, f := range list {
		id := ""
		if o.ShowIDs {
			id = s.Dim(f.ID) + " "
		}
		title := f.Title
		if f.Accepted != nil {
			title += s.Dim(" (accepted: " + f.Accepted.Reason + ")")
		}
		fmt.Fprintf(w, "  %s%s %s %s\n", id, Pad(f.Module, 8), s.Severity(f.Severity, 8), title)
		if o.Fix && !f.Fix.Empty() {
			writeFix(w, s, f.Fix, "      ")
		}
	}
	if o.AllFindings && len(passed) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, s.Bold("Passed"))
		for _, p := range passed {
			idPad := ""
			if o.ShowIDs {
				idPad = "       "
			}
			fmt.Fprintf(w, "  %s%s %s %s\n", idPad, Pad(p.Module, 8), s.Green(Pad("OK", 8)), p.Title)
		}
	}
	fmt.Fprintln(w)
}

func writeFix(w io.Writer, s Style, f *finding.Fix, indent string) {
	if f.Note != "" {
		for line := range strings.SplitSeq(f.Note, "\n") {
			fmt.Fprintln(w, indent+s.Dim(line))
		}
	}
	for _, c := range f.Commands {
		fmt.Fprintln(w, indent+s.Green("$ ")+c)
	}
	if f.Diff != "" {
		for line := range strings.SplitSeq(strings.TrimRight(f.Diff, "\n"), "\n") {
			switch {
			case strings.HasPrefix(line, "+"):
				line = s.Green(line)
			case strings.HasPrefix(line, "-"):
				line = s.Red(line)
			}
			fmt.Fprintln(w, indent+line)
		}
	}
}

// CountsLine renders "1 critical, 2 high, 1 medium, 1 low (79 passed)".
func CountsLine(s Style, sum report.Summary) string {
	parts := []string{
		colorCount(s, sum.Critical, "critical", finding.Critical),
		colorCount(s, sum.High, "high", finding.High),
		colorCount(s, sum.Medium, "medium", finding.Medium),
		colorCount(s, sum.Low, "low", finding.Low),
	}
	extra := fmt.Sprintf("%d passed", sum.Passed)
	if sum.Accepted > 0 {
		extra += fmt.Sprintf(", %d accepted", sum.Accepted)
	}
	return strings.Join(parts, ", ") + " (" + extra + ")"
}

func colorCount(s Style, n int, word string, sev finding.Severity) string {
	text := fmt.Sprintf("%d %s", n, word)
	if n == 0 {
		return text
	}
	return styled(s, sev, text)
}

func styled(s Style, sev finding.Severity, text string) string {
	switch sev {
	case finding.Critical:
		return s.wrap(bold+magenta, text)
	case finding.High:
		return s.wrap(bold+red, text)
	case finding.Medium:
		return s.wrap(yellow, text)
	}
	return s.wrap(cyan, text)
}

// Summary writes the summary block for a finished scan.
func Summary(w io.Writer, s Style, r *report.Report) {
	fmt.Fprintln(w, CountsLine(s, r.Summary))
	if r.Changes.Previous != "" {
		fmt.Fprintf(w, "%d new, %d resolved since last scan\n", len(r.Changes.New), len(r.Changes.Resolved))
	} else {
		fmt.Fprintln(w, "First scan: no previous scan to compare with")
	}
	if len(r.Errors) > 0 {
		fmt.Fprintln(w, s.Yellow(fmt.Sprintf("%d checks could not run (see vetctl report)", len(r.Errors))))
	}
}

// Duration formats a duration like "3.4s" or "2m05s".
func Duration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	d = d.Round(time.Second)
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

// Detail writes everything about one finding, including the fix.
func Detail(w io.Writer, s Style, f finding.Finding) {
	fmt.Fprintf(w, "%s %s\n", s.Severity(f.Severity, 0), s.Bold(f.Title))
	fmt.Fprintf(w, "  ID       %s\n", f.ID)
	fmt.Fprintf(w, "  Module   %s\n", f.Module)
	fmt.Fprintf(w, "  Check    %s\n", f.Check)
	if f.Subject != "" {
		fmt.Fprintf(w, "  Subject  %s\n", f.Subject)
	}
	if len(f.Tags) > 0 {
		fmt.Fprintf(w, "  Tags     %s\n", strings.Join(f.Tags, ", "))
	}
	if f.Accepted != nil {
		line := "  Accepted " + f.Accepted.Reason
		if f.Accepted.Expires != nil {
			line += " (until " + f.Accepted.Expires.Format("2006-01-02") + ")"
		}
		fmt.Fprintln(w, line)
	}
	if f.Detail != "" {
		fmt.Fprintln(w)
		for line := range strings.SplitSeq(f.Detail, "\n") {
			fmt.Fprintln(w, "  "+line)
		}
	}
	if len(f.Evidence) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, s.Bold("Evidence"))
		for _, k := range sortedKeys(f.Evidence) {
			fmt.Fprintf(w, "  %s: %v\n", k, f.Evidence[k])
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("Fix"))
	if f.Fix.Empty() {
		fmt.Fprintln(w, "  No automatic fix suggestion. See the references below.")
	} else {
		writeFix(w, s, f.Fix, "  ")
	}
	if len(f.References) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, s.Bold("References"))
		for _, r := range f.References {
			fmt.Fprintln(w, "  "+r)
		}
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
