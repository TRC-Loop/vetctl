// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/store"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

// latest loads the newest full scan and applies the current acceptances,
// so accepting a risk shows up without rescanning.
func (a *app) latest() (*report.Report, store.Store, error) {
	if _, err := a.config(); err != nil {
		return nil, store.Store{}, err
	}
	st := a.store("")
	rep, err := st.Latest()
	if errors.Is(err, store.ErrNoScans) {
		return nil, st, noScansError(st.ReportDir)
	}
	if err != nil {
		return nil, st, err
	}
	acc, err := st.LoadAccepted()
	if err != nil {
		return nil, st, err
	}
	active := store.ActiveAcceptances(acc, time.Now())
	for i := range rep.Findings {
		if v, ok := active[rep.Findings[i].ID]; ok {
			rep.Findings[i].Accepted = &v
		} else {
			rep.Findings[i].Accepted = nil
		}
	}
	rep.Recount()
	return rep, st, nil
}

func newStatusCmd(a *app) *cobra.Command {
	var showAccepted bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show open findings from the last scan",
		Long: `Show the open findings from the most recent full scan, with accepted
risks applied. Reads local files only; it does not scan.`,
		Example: `  vetctl status
  vetctl status --accepted              # include accepted risks
  vetctl status --json | jq -r '.[].id'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rep, _, err := a.latest()
			if err != nil {
				return err
			}
			list := rep.Active()
			if showAccepted {
				list = rep.Findings
			}
			finding.SortBySeverity(list)
			if a.json {
				if list == nil {
					list = []finding.Finding{}
				}
				return a.writeJSON(list)
			}
			s := a.style(a.stdout)
			if len(list) == 0 {
				if ui.IsTerminal(a.stdout) {
					fmt.Fprintf(a.stdout, "No open findings (last scan %s).\n", rep.FinishedAt.Local().Format("2006-01-02 15:04"))
				}
				return nil
			}
			ui.Findings(a.stdout, s, list, nil, ui.ListOptions{ShowIDs: true, Accepted: showAccepted})
			if ui.IsTerminal(a.stdout) {
				fmt.Fprintln(a.stdout, ui.CountsLine(s, rep.Summary))
				fmt.Fprintf(a.stderr, "Last scan %s (%s ago)\n", rep.FinishedAt.Local().Format("2006-01-02 15:04"), ui.Duration(time.Since(rep.FinishedAt).Round(time.Minute)))
			}
			return nil
		},
	}
	c.Flags().BoolVar(&showAccepted, "accepted", false, "include accepted risks")
	return c
}

func newShowCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "show <id>",
		Short: "Show details and the fix for one finding",
		Long: `Show everything about one finding from the last scan: description,
evidence, references and the fix command or config diff. A unique ID prefix
of at least 3 characters is enough.`,
		Example: `  vetctl show a3f9c1
  vetctl show a3f               # unique prefix
  vetctl show a3f9c1 --json`,
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeIDs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, _, err := a.latest()
			if err != nil {
				return err
			}
			f, ok := rep.Find(args[0])
			if !ok {
				return exitcode.New(exitcode.NotFound, "FINDING_NOT_FOUND",
					fmt.Sprintf("no finding %q in the last scan (%s)", args[0], rep.ID), "vetctl status")
			}
			if a.json {
				return a.writeJSON(f)
			}
			ui.Detail(a.stdout, a.style(a.stdout), f)
			return nil
		},
	}
}

func (a *app) completeIDs(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	rep, _, err := a.latest()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.ID+"\t"+f.Title)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func newReportCmd(a *app) *cobra.Command {
	var fix, allFindings bool
	c := &cobra.Command{
		Use:   "report [scan]",
		Short: "Print a full scan report",
		Long: `Print the full report of the last scan, or of the scan named by its ID
(see vetctl history) or file path. Use --json for the raw, versioned report
(schema 1).`,
		Example: `  vetctl report
  vetctl report 2026-12-11T17-44-04 --fix
  vetctl report --json > scan.json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := a.config(); err != nil {
				return err
			}
			st := a.store("")
			var rep *report.Report
			var err error
			if len(args) == 1 {
				rep, err = st.Get(args[0])
				if err != nil {
					return exitcode.Wrap(exitcode.NotFound, "SCAN_NOT_FOUND", err, "vetctl history")
				}
			} else {
				rs, rerr := st.RecentAll(1)
				if errors.Is(rerr, store.ErrNoScans) {
					return noScansError(st.ReportDir)
				}
				if rerr != nil {
					return rerr
				}
				rep = rs[0]
			}
			if a.json {
				return a.writeJSON(rep)
			}
			s := a.style(a.stdout)
			h := rep.Host
			fmt.Fprintf(a.stdout, "%s %s\n", s.Bold("Scan"), rep.ID)
			fmt.Fprintf(a.stdout, "  Host     %s (%s, kernel %s, %s)\n", h.Hostname, orDefault(h.OS.PrettyName, h.OS.ID), h.Kernel, h.Arch)
			fmt.Fprintf(a.stdout, "  Started  %s\n", rep.StartedAt.Local().Format(time.RFC3339))
			fmt.Fprintf(a.stdout, "  Duration %s\n", ui.Duration(time.Duration(rep.DurationMS)*time.Millisecond))
			fmt.Fprintf(a.stdout, "  vetctl   %s\n", rep.Version)
			if rep.Partial {
				fmt.Fprintf(a.stdout, "  Scope    partial (modules %v, software %v)\n", rep.Options.Modules, rep.Options.Targets)
			}
			fmt.Fprintln(a.stdout)
			fmt.Fprintln(a.stdout, s.Bold("Modules"))
			for _, m := range rep.Modules {
				state := fmt.Sprintf("%d checks, %d findings", m.Checks, m.Findings)
				if m.Skipped != "" {
					state = "skipped: " + m.Skipped
				}
				fmt.Fprintf(a.stdout, "  %s %s %s\n", ui.Pad(m.Name, 8), ui.Pad(ui.Duration(time.Duration(m.DurationMS)*time.Millisecond), 7), state)
			}
			fmt.Fprintln(a.stdout)
			ui.Findings(a.stdout, s, rep.Findings, rep.Passed, ui.ListOptions{Fix: fix, AllFindings: allFindings, ShowIDs: true, Accepted: true})
			if len(rep.Errors) > 0 {
				fmt.Fprintln(a.stdout, s.Bold("Errors"))
				for _, e := range rep.Errors {
					fmt.Fprintf(a.stdout, "  %s %s\n", ui.Pad(e.Module, 8), e.Message)
				}
				fmt.Fprintln(a.stdout)
			}
			ui.Summary(a.stdout, s, rep)
			return nil
		},
	}
	c.Flags().BoolVar(&fix, "fix", false, "show fixes under each finding")
	c.Flags().BoolVar(&allFindings, "all-findings", false, "also list passed checks")
	return c
}

func newHistoryCmd(a *app) *cobra.Command {
	var limit int
	c := &cobra.Command{
		Use:   "history",
		Short: "List saved scans",
		Example: `  vetctl history
  vetctl history -n 5
  vetctl history --json | jq -r '.[0].id'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := a.config(); err != nil {
				return err
			}
			st := a.store("")
			rs, err := st.RecentAll(limit)
			if err != nil && !errors.Is(err, store.ErrNoScans) {
				return err
			}
			type row struct {
				ID       string `json:"id"`
				Partial  bool   `json:"partial"`
				Critical int    `json:"critical"`
				High     int    `json:"high"`
				Medium   int    `json:"medium"`
				Low      int    `json:"low"`
				New      int    `json:"new"`
				Resolved int    `json:"resolved"`
			}
			rows := []row{}
			for _, r := range rs {
				rows = append(rows, row{r.ID, r.Partial, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, len(r.Changes.New), len(r.Changes.Resolved)})
			}
			if a.json {
				return a.writeJSON(rows)
			}
			if len(rows) == 0 {
				if ui.IsTerminal(a.stdout) {
					fmt.Fprintf(a.stdout, "No scans in %s.\n", st.ReportDir)
				}
				return nil
			}
			for _, r := range rows {
				scope := "full   "
				if r.Partial {
					scope = "partial"
				}
				fmt.Fprintf(a.stdout, "%s  %s  %d critical, %d high, %d medium, %d low  +%d -%d\n",
					r.ID, scope, r.Critical, r.High, r.Medium, r.Low, r.New, r.Resolved)
			}
			return nil
		},
	}
	c.Flags().IntVarP(&limit, "limit", "n", 20, "number of scans to list")
	return c
}
