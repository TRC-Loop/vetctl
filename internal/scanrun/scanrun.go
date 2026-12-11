// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package scanrun ties a full scan together: host detection, modules,
// privilege drop, saving the report and sending notifications.
package scanrun

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/buildinfo"
	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/modules"
	"github.com/TRC-Loop/vetctl/internal/notify"
	"github.com/TRC-Loop/vetctl/internal/privdrop"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/store"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Options for one scan run.
type Options struct {
	Scan      scan.Options
	ReportDir string // overrides general.report_dir
	NoSave    bool
	NoNotify  bool
	Root      string // filesystem root, "/" for the live system
}

// Result of a scan run.
type Result struct {
	Report     *report.Report
	Previous   *report.Report
	ReportPath string
	Notes      []string // things worth telling the user on stderr
}

// UserAgent is sent with every HTTP request.
func UserAgent() string {
	return "vetctl/" + buildinfo.Version + " (+https://github.com/TRC-Loop/vetctl)"
}

type uaTransport struct{ base http.RoundTripper }

func (t uaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("User-Agent") == "" {
		r = r.Clone(r.Context())
		r.Header.Set("User-Agent", UserAgent())
	}
	return t.base.RoundTrip(r)
}

// HTTPClient returns the client used for feeds and notifications.
func HTTPClient(cfg *config.Config) *http.Client {
	return &http.Client{Timeout: cfg.Feeds.Timeout.Duration, Transport: uaTransport{http.DefaultTransport}}
}

// SelectModules filters the module list by config, explicit names and
// software targets: with targets, only modules that support them run.
func SelectModules(cfg *config.Config, names, targets []string) ([]scan.Module, error) {
	mods, err := selectByName(cfg, names)
	if err != nil || len(targets) == 0 {
		return mods, err
	}
	var out []scan.Module
	for _, m := range mods {
		if t, ok := m.(scan.Targeted); ok && t.SupportsTargets() {
			out = append(out, m)
		}
	}
	return out, nil
}

func selectByName(cfg *config.Config, names []string) ([]scan.Module, error) {
	all := modules.All()
	known := modules.Names()
	for _, n := range names {
		if !slices.Contains(known, n) {
			return nil, exitcode.New(exitcode.Usage, "UNKNOWN_MODULE",
				fmt.Sprintf("unknown module %q (available: %s)", n, strings.Join(known, ", ")), "vetctl scan --help")
		}
	}
	var out []scan.Module
	for _, m := range all {
		if len(names) > 0 {
			if slices.Contains(names, m.Name()) {
				out = append(out, m)
			}
			continue
		}
		if cfg.ModuleEnabled(m.Name()) {
			out = append(out, m)
		}
	}
	return out, nil
}

// Run performs a scan.
func Run(ctx context.Context, cfg *config.Config, opts Options, sink scan.Sink) (*Result, error) {
	for i, t := range opts.Scan.Targets {
		opts.Scan.Targets[i] = scan.NormalizeTarget(t)
	}
	mods, err := SelectModules(cfg, opts.Scan.Modules, opts.Scan.Targets)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	if os.Geteuid() != 0 {
		res.Notes = append(res.Notes, "not running as root: many checks will be incomplete (run: sudo vetctl scan)")
	}
	reportDir := cfg.General.ReportDir
	if opts.ReportDir != "" {
		reportDir = opts.ReportDir
	}
	st := store.Store{ReportDir: reportDir, StateDir: cfg.General.StateDir, Keep: cfg.General.KeepScans}

	prev, err := st.Latest()
	if err != nil && !errors.Is(err, store.ErrNoScans) {
		res.Notes = append(res.Notes, "could not read previous scan: "+err.Error())
	}
	res.Previous = prev
	accepted, err := st.LoadAccepted()
	if err != nil {
		res.Notes = append(res.Notes, "could not read accepted risks: "+err.Error())
	}

	root := opts.Root
	if root == "" {
		root = "/"
	}
	runner := sysx.ExecRunner{Timeout: cfg.General.CommandTimeout.Duration}
	fsys := sysx.FS{Root: root}
	env := &scan.Env{
		Config:   cfg,
		Host:     host.Detect(ctx, fsys, runner),
		FS:       fsys,
		Run:      runner,
		Opts:     opts.Scan,
		HTTP:     HTTPClient(cfg),
		Previous: prev,
		Now:      time.Now,
		Debugf:   func(string, ...any) {},
	}
	env.History = func(n int) []*report.Report {
		rs, _ := st.Recent(n)
		return rs
	}
	eng := &scan.Engine{
		Modules:  mods,
		Sink:     sink,
		Accepted: store.ActiveAcceptances(accepted, time.Now()),
		Version:  buildinfo.Version,
	}
	rep := eng.Run(ctx, env)
	res.Report = rep
	if ctx.Err() != nil {
		return res, ctx.Err()
	}

	// Everything below writes files or talks to the network: do it unprivileged.
	if note, err := privdrop.To(cfg.General.User); err != nil {
		res.Notes = append(res.Notes, "privilege drop failed, continuing as current user: "+err.Error())
	} else if note != "" && os.Getenv("VETCTL_DEBUG") != "" {
		res.Notes = append(res.Notes, note)
	}

	if !opts.NoSave {
		p, err := st.Save(rep)
		if err != nil {
			return res, exitcode.Wrap(exitcode.Permission, "SAVE_FAILED",
				fmt.Errorf("could not save report to %s: %w", reportDir, err),
				"sudo install -d -o "+cfg.General.User+" -m 0750 "+reportDir)
		}
		res.ReportPath = p
	}
	if err := notify.Prometheus(cfg.Prometheus, rep); err != nil {
		res.Notes = append(res.Notes, "prometheus textfile: "+err.Error())
	}
	if !opts.NoNotify {
		if err := notify.Scan(ctx, cfg, rep, prev, env.HTTP); err != nil {
			res.Notes = append(res.Notes, "notification failed: "+err.Error())
		}
	}
	return res, nil
}
