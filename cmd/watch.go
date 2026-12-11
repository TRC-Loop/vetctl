// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/scanrun"
	"github.com/TRC-Loop/vetctl/internal/sysx"
	"github.com/TRC-Loop/vetctl/internal/ui"
	"github.com/TRC-Loop/vetctl/internal/watcher"
)

func newWatchCmd(a *app) *cobra.Command {
	var noNotify bool
	c := &cobra.Command{
		Use:   "watch",
		Short: "Run the always-on watcher",
		Long: `Run the watcher in the foreground until it is stopped. It reacts in real
time to canary file access, risky SSH logins (bursts of failures, root
logins, logins at odd hours, a success right after a burst) and drift in
SUID binaries, authorized_keys and cron, and sends a notification for each
event. What it watches is set in [watcher]; everything else stays in the
scheduled scan.

Normally started by the vetctl-watch systemd service (OpenRC on Alpine).
Events are logged to stderr, one line each.`,
		Example: `  sudo vetctl watch                 # run in the foreground
  sudo vetctl watch --no-notify     # log only, send nothing
  systemctl enable --now vetctl-watch`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			if os.Geteuid() != 0 {
				fmt.Fprintln(a.stderr, a.style(a.stderr).Yellow("Note:")+" not running as root: canaries in /root, other users' keys and the journal may be unreadable (run: sudo vetctl watch)")
			}
			style := a.style(a.stderr)
			verb := a.verbosity()
			var mu sync.Mutex
			logf := func(e scan.Event) {
				if verb == ui.Quiet && e.Level != scan.Found && e.Level != scan.Error {
					return
				}
				if e.Level == scan.Debug && verb < ui.Verbose {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				fmt.Fprintln(a.stderr, ui.FormatEvent(style, e))
			}
			host, _ := os.Hostname()
			opts := watcher.Options{
				Config:   cfg,
				Hostname: host,
				HTTP:     scanrun.HTTPClient(cfg),
				FS:       sysx.FS{Root: "/"},
				Run:      sysx.ExecRunner{Timeout: cfg.General.CommandTimeout.Duration},
				Log:      logf,
			}
			if noNotify {
				opts.Send = func(context.Context, finding.Finding) error { return nil }
			}
			if err := watcher.New(opts).Run(cmd.Context()); err != nil {
				return exitcode.Wrap(exitcode.Runtime, "WATCH_FAILED", err, "vetctl watch --help")
			}
			return nil
		},
	}
	c.Flags().BoolVar(&noNotify, "no-notify", false, "log events but do not send notifications")
	return c
}
