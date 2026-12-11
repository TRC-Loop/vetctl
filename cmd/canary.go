// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/canary"
	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/sysx"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

func newCanaryCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "canary",
		Short: "Create and list canary files",
		Long: `Canary files are decoys that look like forgotten credentials. Nothing
legitimate should touch them, so the scan (and the watcher, in real time)
reports any access, change or deletion as critical.

The default set is ` + fmt.Sprint(canary.DefaultPaths) + `; add more with
behaviour.canary_paths. vetctl never reads canary contents itself. Exclude
the canaries from backup and indexing tools that read every file.`,
		Example: `  sudo vetctl canary create
  vetctl canary list
  vetctl canary list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	c.AddCommand(newCanaryCreateCmd(a), newCanaryListCmd(a))
	for _, sub := range c.Commands() {
		addDocsFooter(sub)
	}
	return c
}

func newCanaryCreateCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "create",
		Short: "Create the canary files and record them",
		Long: `Create the default canaries and those in behaviour.canary_paths, and
record their metadata in general.state_dir/canaries.json. Existing files that
are not recorded canaries are never overwritten. Running it again recreates
recorded canaries, which resets them after an alert.`,
		Example: `  sudo vetctl canary create
  sudo vetctl canary create --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			known, err := canary.Load(cfg.General.StateDir)
			if err != nil {
				return err
			}
			paths := canary.Paths(cfg.Behaviour.CanaryPaths)
			created, skipped, err := canary.Create(sysx.FS{Root: "/"}, paths, known, time.Now())
			// Keep recorded canaries that were not recreated.
			all := created
			for _, k := range known {
				dup := false
				for _, c := range created {
					if c.Path == k.Path {
						dup = true
					}
				}
				if !dup {
					all = append(all, k)
				}
			}
			if serr := canary.Save(cfg.General.StateDir, all); serr != nil && err == nil {
				err = serr
			}
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					return exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl canary create")
				}
				return err
			}
			if a.json {
				return a.writeJSON(map[string]any{"created": created, "skipped": orEmpty(skipped)})
			}
			for _, c := range created {
				fmt.Fprintln(a.stdout, c.Path)
			}
			for _, s := range skipped {
				fmt.Fprintf(a.stderr, "skipped %s: a file that is not a canary already exists there\n", s)
			}
			return nil
		},
	}
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func newCanaryListCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List canary files and their status",
		Example: `  vetctl canary list
  vetctl canary list --json | jq '.[] | select(.status != "ok")'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			entries, err := canary.Load(cfg.General.StateDir)
			if err != nil {
				if errors.Is(err, os.ErrPermission) {
					return exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl canary list")
				}
				return err
			}
			results := canary.Check(sysx.FS{Root: "/"}, entries)
			if a.json {
				if results == nil {
					results = []canary.Result{}
				}
				return a.writeJSON(results)
			}
			if len(results) == 0 {
				if ui.IsTerminal(a.stdout) {
					fmt.Fprintln(a.stdout, "No canary files. Create them with: sudo vetctl canary create")
				}
				return nil
			}
			s := a.style(a.stdout)
			for _, r := range results {
				state := s.Green(ui.Pad("ok", 9))
				if r.Status != canary.OK {
					state = s.Red(ui.Pad(string(r.Status), 9))
				}
				line := state + " " + r.Entry.Path
				if r.Detail != "" {
					line += "  " + s.Dim(r.Detail)
				}
				fmt.Fprintln(a.stdout, line)
			}
			return nil
		},
	}
}
