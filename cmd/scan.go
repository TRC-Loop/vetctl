// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/modules"
	"github.com/TRC-Loop/vetctl/internal/notify"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/scanrun"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

func newScanCmd(a *app) *cobra.Command {
	var (
		opts        scanrun.Options
		deep        bool
		fix         bool
		allFindings bool
		moduleList  []string
	)
	c := &cobra.Command{
		Use:   "scan [software...]",
		Short: "Run a scan",
		Long: `Run all enabled modules and save the report.

With software names (docker, nginx, apache, npm, or any package name) only
checks for that software run: matching packages and images in the
vulnerability check, the software specific checks, and their open ports.
Scans limited by software or --module are partial: they are saved but never
used as the baseline for "changes since last scan".

The live log and progress bar are written to stderr and only shown at an
interactive terminal. The findings list and summary go to stdout.`,
		Example: `  sudo vetctl scan                      # full scan
  sudo vetctl scan nginx npm            # only nginx and Nginx Proxy Manager
  sudo vetctl scan --deep --fix         # everything, with fix commands
  sudo vetctl scan --json | jq '.summary'`,
		Args: cobra.ArbitraryArgs,
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return []string{"docker", "nginx", "apache", "npm", "openssh"}, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			if deep {
				opts.Scan.DockerDeep, opts.Scan.FSDeep = true, true
			}
			for _, m := range moduleList {
				for p := range strings.SplitSeq(m, ",") {
					if p = strings.TrimSpace(p); p != "" {
						opts.Scan.Modules = append(opts.Scan.Modules, p)
					}
				}
			}
			opts.Scan.Targets = args
			if cfg.Feeds.Offline {
				opts.Scan.Offline = true
			}

			sink, closeSink := a.scanSink()
			start := time.Now()
			res, err := scanrun.Run(cmd.Context(), cfg, opts, sink)
			closeSink()
			if err != nil {
				if cfg.Notify.OnFailure && !opts.NoNotify && !errors.Is(err, context.Canceled) {
					host, _ := os.Hostname()
					_ = notify.Failure(context.Background(), cfg, host, err, scanrun.HTTPClient(cfg))
				}
				return err
			}
			for _, n := range res.Notes {
				fmt.Fprintln(a.stderr, a.style(a.stderr).Yellow("Note:")+" "+n)
			}
			rep := res.Report
			if a.json {
				if err := a.writeJSON(rep); err != nil {
					return err
				}
			} else {
				s := a.style(a.stdout)
				if !a.quiet || a.verbose {
					ui.Findings(a.stdout, s, rep.Findings, rep.Passed, ui.ListOptions{Fix: fix, AllFindings: allFindings, ShowIDs: true})
				}
				ui.Summary(a.stdout, s, rep)
				es := a.style(a.stderr)
				fmt.Fprintf(a.stderr, "Done in %s\n", ui.Duration(time.Since(start)))
				if res.ReportPath != "" {
					fmt.Fprintf(a.stderr, "Report saved to %s\n", res.ReportPath)
				}
				if rep.Summary.Total() > 0 && !fix {
					fmt.Fprintln(a.stderr, es.Dim("Details and fixes: vetctl show <id>"))
				}
			}
			a.exit = exitcode.ForScan(cfg.General.ExitCodes, rep.Summary.Max())
			return nil
		},
	}
	f := c.Flags()
	f.BoolVar(&opts.Scan.DockerDeep, "docker-deep", false, "also scan packages inside every Docker image")
	f.BoolVar(&opts.Scan.FSDeep, "fs-deep", false, "walk the whole filesystem instead of high-risk directories")
	f.BoolVar(&deep, "deep", false, "enable all deep scans (--docker-deep --fs-deep)")
	f.BoolVar(&fix, "fix", false, "show the fix command or config diff under each finding")
	f.BoolVar(&allFindings, "all-findings", false, "also list passed checks")
	f.StringSliceVarP(&moduleList, "module", "m", nil, "only run these modules ("+strings.Join(modules.Names(), ", ")+")")
	f.StringVar(&opts.ReportDir, "report-dir", "", "write the report here instead of general.report_dir")
	f.BoolVar(&opts.NoNotify, "no-notify", false, "do not send notifications")
	f.BoolVar(&opts.Scan.Offline, "offline", false, "do not use the network; use cached feeds only")
	_ = c.RegisterFlagCompletionFunc("module", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return modules.Names(), cobra.ShellCompDirectiveNoFileComp
	})
	return c
}

// scanSink picks the live output for stderr: a live log with progress bar
// at a terminal, plain lines with -v otherwise, nothing for --json or -q.
func (a *app) scanSink() (scan.Sink, func()) {
	if a.json {
		return scan.NopSink{}, func() {}
	}
	if ui.IsTerminal(a.stderr) {
		if a.quiet && !a.verbose {
			return scan.NopSink{}, func() {}
		}
		live := ui.NewLive(a.stderr, ui.UseColor(ui.ColorMode(a.color), a.stderr), a.verbosity(), true)
		return live, live.Close
	}
	if a.verbose {
		return ui.NewLines(a.stderr, a.verbosity()), func() {}
	}
	return scan.NopSink{}, func() {}
}
