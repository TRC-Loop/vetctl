// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package cmd is the vetctl command line: flags, routing and output. The
// actual work lives in internal packages.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/buildinfo"
	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/store"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

// DocsURL is the documentation site.
const DocsURL = "https://trc-loop.github.io/vetctl"

// IssuesURL is where crashes should be reported.
const IssuesURL = "https://github.com/TRC-Loop/vetctl/issues/new"

// app holds global flags and lazily loaded config for one invocation.
type app struct {
	stdin          io.Reader
	stdout, stderr io.Writer

	configPath string
	color      string
	noColor    bool
	quiet      bool
	verbose    bool
	vcount     int // how often -v was given
	json       bool
	noInput    bool

	cfg *config.Config
	// exit is the code a successful command wants (e.g. scan severity).
	exit int
}

// silentExit carries an exit code without an error message.
type silentExit int

func (s silentExit) Error() string { return fmt.Sprintf("exit %d", int(s)) }

// Main runs vetctl and returns the process exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sig atomic.Int32
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		s, ok := <-sigs
		if !ok {
			return
		}
		if s == syscall.SIGTERM {
			sig.Store(int32(exitcode.Terminated))
		} else {
			sig.Store(int32(exitcode.Interrupted))
		}
		cancel()
	}()

	a := &app{stdin: stdin, stdout: stdout, stderr: stderr}
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(stderr, "\nCrash: internal panic in %s\n", buildinfo.String())
			fmt.Fprintf(stderr, "Command: vetctl %s\n", strings.Join(args, " "))
			fmt.Fprintf(stderr, "This is a bug in vetctl, not something you did. Please report it at %s\n", IssuesURL)
			fmt.Fprintf(stderr, "with the output below.\n\npanic: %v\n%s", p, debug.Stack())
			code = exitcode.Runtime
		}
	}()

	root := newRootCmd(a)
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(ctx)

	if s := sig.Load(); s != 0 {
		if s == int32(exitcode.Interrupted) {
			fmt.Fprintln(stderr, "\nInterrupted.")
		}
		return int(s)
	}
	if err == nil {
		return a.exit
	}
	var se silentExit
	if errors.As(err, &se) {
		return int(se)
	}
	mode := "severity"
	if a.cfg != nil {
		mode = a.cfg.General.ExitCodes
	}
	var e *exitcode.Error
	if !errors.As(err, &e) {
		// Cobra usage errors are plain errors raised before RunE.
		if isUsageError(err) {
			e = exitcode.Wrap(exitcode.Usage, "USAGE", err, "vetctl --help")
		} else {
			e = exitcode.Wrap(exitcode.Runtime, "RUNTIME", err, "")
		}
	}
	printError(a, e)
	return exitcode.Of(e, mode)
}

func isUsageError(err error) bool {
	msg := err.Error()
	for _, p := range []string{"unknown command", "unknown flag", "unknown shorthand", "flag needs an argument", "invalid argument", "accepts ", "requires at least", "requires at most", "required flag", "if any flags in the group"} {
		if strings.Contains(msg, p) {
			return true
		}
	}
	return false
}

func printError(a *app, e *exitcode.Error) {
	if a.json {
		out := map[string]any{"error": map[string]any{
			"code":      e.Code,
			"exit_code": exitcode.Of(e, "severity"),
			"message":   e.Error(),
			"run":       e.Run,
			"retryable": e.Exit == exitcode.Runtime,
		}}
		_ = json.NewEncoder(a.stderr).Encode(out)
		return
	}
	s := a.style(a.stderr)
	fmt.Fprintf(a.stderr, "%s %s\n", s.Red("Error:"), e.Error())
	if e.Run != "" {
		fmt.Fprintf(a.stderr, "Run: %s\n", e.Run)
	}
}

func newRootCmd(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:   "vetctl",
		Short: "Lightweight Linux server health and security checker",
		Long: `vetctl checks a Linux server for vulnerable packages, weak configuration,
risky logins, exposed secrets, failing disks and suspicious activity, and
reports what changed since the last scan. It never changes the system.`,
		Example: `  sudo vetctl scan              # run a scan now
  vetctl status                 # what is open right now
  vetctl show a3f9c1            # details and fix for one finding`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       buildinfo.Version,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := ui.ParseColorMode(a.color); err != nil {
				return exitcode.Wrap(exitcode.Usage, "USAGE", err, "vetctl --help")
			}
			if a.noColor {
				a.color = string(ui.ColorNever)
			}
			a.verbose = a.vcount > 0
			if a.configPath == "" {
				a.configPath = os.Getenv("VETCTL_CONFIG")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return exitcode.Wrap(exitcode.Usage, "USAGE", err, "vetctl --help")
	})

	pf := root.PersistentFlags()
	pf.StringVarP(&a.configPath, "config", "c", "", "config file (default "+config.DefaultPath+", env VETCTL_CONFIG)")
	pf.StringVar(&a.color, "color", "auto", "color output: auto, always or never")
	pf.BoolVar(&a.noColor, "no-color", false, "disable color (same as --color=never)")
	pf.BoolVarP(&a.quiet, "quiet", "q", false, "print only the essentials")
	pf.CountVarP(&a.vcount, "verbose", "v", "print more detail; -vv prints every command, download and lookup (wins over --quiet)")
	pf.BoolVar(&a.json, "json", false, "machine readable JSON on stdout, JSON errors on stderr")
	pf.BoolVar(&a.noInput, "no-input", false, "never prompt; fail when input is missing")

	root.AddGroup(
		&cobra.Group{ID: "scan", Title: "Scanning:"},
		&cobra.Group{ID: "findings", Title: "Findings:"},
		&cobra.Group{ID: "other", Title: "Other:"},
	)
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			addDocsFooter(c)
			root.AddCommand(c)
		}
	}
	add("scan", newScanCmd(a), newWatchCmd(a), newFeedsCmd(a), newCanaryCmd(a))
	add("findings", newStatusCmd(a), newShowCmd(a), newAcceptCmd(a), newUnacceptCmd(a), newAcceptedCmd(a), newDiffCmd(a), newReportCmd(a), newHistoryCmd(a))
	add("other", newConfigCmd(a), newVersionsCmd(a), newUpdateCmd(a), newVersionCmd(a))
	root.SetHelpCommandGroupID("other")
	root.SetCompletionCommandGroupID("other")
	addDocsFooter(root)
	return root
}

func addDocsFooter(c *cobra.Command) {
	page := "cli/"
	if c.HasParent() || c.Name() != "vetctl" {
		page += c.Name() + "/"
	}
	c.SetUsageTemplate(c.UsageTemplate() + "\nDocs: " + DocsURL + "/" + page + "\n")
}

// config loads the configuration once.
func (a *app) config() (*config.Config, error) {
	if a.cfg != nil {
		return a.cfg, nil
	}
	explicit := a.configPath != ""
	cfg, err := config.Load(a.configPath, explicit)
	if err != nil {
		code := "CONFIG_INVALID"
		if errors.Is(err, os.ErrNotExist) {
			code = "CONFIG_NOT_FOUND"
		} else if errors.Is(err, os.ErrPermission) {
			return nil, exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl ...")
		}
		return nil, exitcode.Wrap(exitcode.Usage, code, err, "check "+orDefault(a.configPath, config.DefaultPath))
	}
	a.cfg = cfg
	return cfg, nil
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func (a *app) style(w io.Writer) ui.Style {
	return ui.Style{On: ui.UseColor(ui.ColorMode(a.color), w)}
}

func (a *app) verbosity() ui.Verbosity {
	switch {
	case a.vcount > 1:
		return ui.Trace
	case a.verbose:
		return ui.Verbose
	case a.quiet:
		return ui.Quiet
	}
	return ui.Normal
}

// store returns the scan store for the loaded config.
func (a *app) store(reportDir string) store.Store {
	dir := a.cfg.General.ReportDir
	if reportDir != "" {
		dir = reportDir
	}
	return store.Store{ReportDir: dir, StateDir: a.cfg.General.StateDir, Keep: a.cfg.General.KeepScans}
}

// writeJSON prints v as indented JSON on stdout.
func (a *app) writeJSON(v any) error {
	enc := json.NewEncoder(a.stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// interactive reports whether we may prompt: stdin and stderr are terminals.
func (a *app) interactive() bool {
	if a.noInput || a.json || os.Getenv("CI") == "true" {
		return false
	}
	return ui.IsTerminal(a.stderr) && isTerminalReader(a.stdin)
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && ui.IsTerminal(f)
}

func noScansError(dir string) error {
	return exitcode.New(exitcode.NotFound, "NO_SCANS", "no scans found in "+dir, "sudo vetctl scan")
}

func platform() string { return runtime.GOOS + "/" + runtime.GOARCH }
