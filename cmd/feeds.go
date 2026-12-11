// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/scanrun"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

func newFeedsCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "feeds",
		Short: "Update or inspect vulnerability and threat feeds",
		Long: `Feeds are cached in general.cache_dir/feeds. With feeds.mode = "cached" a
scan refreshes feeds older than feeds.ttl; with "schedule" scans only use the
cache and "vetctl feeds update" (run by vetctl-feeds.timer) refreshes it.`,
		Example: `  vetctl feeds status
  sudo vetctl feeds update
  vetctl feeds status --json | jq '.[] | select(.fresh == false)'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	c.AddCommand(newFeedsUpdateCmd(a), newFeedsStatusCmd(a))
	for _, sub := range c.Commands() {
		addDocsFooter(sub)
	}
	return c
}

func newFeedsUpdateCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "Refresh all feeds now, regardless of their age",
		Example: `  sudo vetctl feeds update
  sudo vetctl feeds update --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			if cfg.Feeds.Offline {
				return exitcode.New(exitcode.Usage, "OFFLINE", "feeds.offline is set; not updating", "set feeds.offline = false")
			}
			c := feeds.New(cfg, scanrun.HTTPClient(cfg), false)
			if !a.quiet && !a.json {
				fmt.Fprintln(a.stderr, "Updating feeds...")
			}
			start := time.Now()
			err = c.UpdateAll(cmd.Context())
			st := c.Status()
			if a.json {
				if st == nil {
					st = []feeds.Status{}
				}
				if jerr := a.writeJSON(st); jerr != nil {
					return jerr
				}
			} else if !a.quiet {
				for _, s := range st {
					fmt.Fprintf(a.stderr, "  %s %s\n", ui.Pad(s.Name, 12), sizeOf(s.Size))
				}
				fmt.Fprintf(a.stderr, "Done in %s\n", ui.Duration(time.Since(start)))
			}
			if err != nil {
				return exitcode.Wrap(exitcode.Runtime, "FEED_UPDATE_FAILED", err, "vetctl feeds status")
			}
			return nil
		},
	}
}

func newFeedsStatusCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show cached feeds and their age",
		Example: `  vetctl feeds status
  vetctl feeds status --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			st := feeds.New(cfg, scanrun.HTTPClient(cfg), true).Status()
			if a.json {
				if st == nil {
					st = []feeds.Status{}
				}
				return a.writeJSON(st)
			}
			if len(st) == 0 {
				if ui.IsTerminal(a.stdout) {
					fmt.Fprintln(a.stdout, "No cached feeds yet. Run: sudo vetctl feeds update")
				}
				return nil
			}
			s := a.style(a.stdout)
			for _, f := range st {
				age := "never"
				if !f.Fetched.IsZero() {
					age = ui.Duration(time.Since(f.Fetched).Round(time.Minute)) + " ago"
				}
				state := s.Green("fresh")
				if !f.Fresh {
					state = s.Yellow("stale")
				}
				fmt.Fprintf(a.stdout, "%s %s %s %s\n", ui.Pad(f.Name, 12), ui.Pad(state, 5), ui.Pad(age, 14), sizeOf(f.Size))
			}
			return nil
		},
	}
}

func sizeOf(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
