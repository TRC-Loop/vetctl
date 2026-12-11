// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package scan runs modules and collects their results into a report.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Module is one area of checks, e.g. "vulns" or "disk".
type Module interface {
	// Name is a short lowercase identifier of at most 8 characters.
	Name() string
	// Description is one line for help output.
	Description() string
	// Run performs the checks and reports through r. Returning an error
	// records it in the report; returning a SkipError marks the module skipped.
	Run(ctx context.Context, env *Env, r *Reporter) error
}

// SkipError marks a module as not applicable on this host.
type SkipError struct{ Reason string }

func (e SkipError) Error() string { return "skipped: " + e.Reason }

// Skip returns a SkipError.
func Skip(format string, args ...any) error { return SkipError{fmt.Sprintf(format, args...)} }

// Options are the scan flags.
type Options struct {
	DockerDeep bool
	FSDeep     bool
	Offline    bool
	Modules    []string
	// Targets limits the scan to named software (vetctl scan nginx docker).
	// Empty means everything. Values are normalized with NormalizeTarget.
	Targets []string
}

// Targeted is implemented by modules that can limit themselves to the
// software named in Options.Targets. When targets are given, only
// targeted modules run.
type Targeted interface {
	SupportsTargets() bool
}

var targetAliases = map[string]string{
	"apache2":             "apache",
	"httpd":               "apache",
	"nginx-proxy-manager": "npm",
	"nginxproxymanager":   "npm",
	"npm":                 "npm",
	"dockerd":             "docker",
	"containers":          "docker",
	"sshd":                "openssh",
	"ssh":                 "openssh",
}

// NormalizeTarget lower-cases a target and resolves aliases
// ("httpd" and "apache2" become "apache", "nginx-proxy-manager" becomes "npm").
func NormalizeTarget(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	if a, ok := targetAliases[t]; ok {
		return a
	}
	return t
}

// Wants reports whether the scan covers any of the given software names.
// It is true when no targets are set.
func (o Options) Wants(names ...string) bool {
	if len(o.Targets) == 0 {
		return true
	}
	for _, t := range o.Targets {
		for _, n := range names {
			if NormalizeTarget(n) == t {
				return true
			}
		}
	}
	return false
}

// MatchesTarget reports whether a package or image name belongs to one of
// the targets (exact, or prefix followed by a separator, e.g. "nginx" matches
// "nginx-common" and "nginx:1.27"). True when no targets are set.
func (o Options) MatchesTarget(name string) bool {
	if len(o.Targets) == 0 {
		return true
	}
	name = strings.ToLower(name)
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	for _, t := range o.Targets {
		cands := []string{t}
		switch t {
		case "apache":
			cands = append(cands, "apache2", "httpd")
		case "npm":
			cands = append(cands, "nginx-proxy-manager")
		case "docker":
			cands = append(cands, "docker.io", "docker-ce", "containerd", "moby", "runc")
		case "openssh":
			cands = append(cands, "openssh-server", "openssh-client")
		}
		for _, c := range cands {
			if name == c {
				return true
			}
			for _, sep := range []string{"-", ":", "_", "."} {
				if strings.HasPrefix(name, c+sep) {
					return true
				}
			}
		}
	}
	return false
}

// Env is everything a module may use. Modules must only read the system
// through FS and Run so they can be tested against fixtures.
type Env struct {
	Config   *config.Config
	Host     host.Info
	FS       sysx.FS
	Run      sysx.Runner
	Opts     Options
	HTTP     *http.Client
	Previous *report.Report
	// History returns up to n previous reports, newest first.
	History func(n int) []*report.Report
	Now     func() time.Time
	// Debugf logs at debug level (shown with -v). Safe for concurrent use.
	Debugf func(format string, args ...any)

	memo sync.Map
}

type memoEntry struct {
	once sync.Once
	val  any
	err  error
}

// Memo computes a value once per scan and shares it between modules, e.g.
// the package inventory. fn must not call Memo with the same key.
func (e *Env) Memo(key string, fn func() (any, error)) (any, error) {
	v, _ := e.memo.LoadOrStore(key, &memoEntry{})
	m := v.(*memoEntry)
	m.once.Do(func() { m.val, m.err = fn() })
	return m.val, m.err
}

// PrevState decodes state from the previous report.
func (e *Env) PrevState(key string, v any) bool { return e.Previous.GetState(key, v) }

// Level of a log event.
type Level int

const (
	Debug Level = iota
	Info
	OK
	Warn
	Error
	Found // a finding
)

// Event is something to show in the live log.
type Event struct {
	Time    time.Time
	Level   Level
	Module  string
	Message string
	Finding *finding.Finding
}

// Sink receives live progress. Implementations must be safe for concurrent use.
type Sink interface {
	ModuleStart(index, total int, name string)
	Progress(done, total int)
	// Status shows what the module is doing right now, such as a download.
	// It is transient: shown on the progress line, never logged.
	Status(Status)
	Event(Event)
	ModuleEnd(name string, dur time.Duration)
}

// NopSink discards everything.
type NopSink struct{}

func (NopSink) ModuleStart(int, int, string) {}
func (NopSink) Progress(int, int)            {}
func (NopSink) Status(Status)                {}

// Status is the current activity of a module. With Total > 0 it is a task
// with its own progress (Done of Total, in bytes when Bytes is set).
type Status struct {
	Text        string
	Done, Total int64
	Bytes       bool
}

func (NopSink) Event(Event)                     {}
func (NopSink) ModuleEnd(string, time.Duration) {}

// Reporter collects results for one module.
type Reporter struct {
	mu       sync.Mutex
	module   string
	sink     Sink
	now      func() time.Time
	total    int
	done     int
	findings []finding.Finding
	passed   []finding.Check
	errors   []report.Error
	state    map[string]any
	ids      map[string]bool // finding IDs used in this scan, shared by all modules
}

// Module returns the module name.
func (r *Reporter) Module() string { return r.module }

// AddTotal raises the number of expected checks (for the progress bar).
func (r *Reporter) AddTotal(n int) {
	r.mu.Lock()
	r.total += n
	t, d := r.total, r.done
	r.mu.Unlock()
	r.sink.Progress(d, t)
}

func (r *Reporter) step() {
	r.done++
	if r.done > r.total {
		r.total = r.done
	}
	d, t := r.done, r.total
	r.mu.Unlock()
	r.sink.Progress(d, t)
	r.mu.Lock()
}

// Pass records a passed check. Shown as OK in the live log.
func (r *Reporter) Pass(check, title string) {
	r.mu.Lock()
	r.passed = append(r.passed, finding.Check{Module: r.module, Check: check, Title: title})
	r.step()
	r.mu.Unlock()
	r.sink.Event(Event{Time: r.now(), Level: OK, Module: r.module, Message: title})
}

// Find records a finding. Module and ID are filled in.
func (r *Reporter) Find(f finding.Finding) {
	f.Module = r.module
	f.EnsureID()
	if f.Severity == finding.None {
		f.Severity = finding.Low
	}
	r.mu.Lock()
	// Two findings with the same subject (e.g. two installed versions of a
	// package) would share an ID; mix in the title, which names the version.
	if r.ids != nil {
		for i := 0; r.ids[f.ID] && i < 8; i++ {
			f.ID = finding.MakeID(f.Module, f.Check, f.Subject+"\x00"+f.Title+strings.Repeat("\x00", i))
		}
		r.ids[f.ID] = true
	}
	r.findings = append(r.findings, f)
	r.step()
	r.mu.Unlock()
	r.sink.Event(Event{Time: r.now(), Level: Found, Module: r.module, Message: f.Title, Finding: &f})
}

// Done counts a check that neither passed nor found anything (e.g. not
// applicable) without logging it.
func (r *Reporter) Done() {
	r.mu.Lock()
	r.step()
	r.mu.Unlock()
}

// Info logs an informational message.
func (r *Reporter) Info(format string, args ...any) { r.log(Info, format, args...) }

// Debug logs a message shown only with -v.
func (r *Reporter) Debug(format string, args ...any) { r.log(Debug, format, args...) }

// Warn logs a warning (not recorded as an error).
func (r *Reporter) Warn(format string, args ...any) { r.log(Warn, format, args...) }

// Status shows what the module is doing right now (empty clears it).
func (r *Reporter) Status(format string, args ...any) {
	r.sink.Status(Status{Text: fmt.Sprintf(format, args...)})
}

// Task shows a task with its own progress bar: done of total items, or
// bytes when bytes is set. A total of 0 shows the text without a bar.
func (r *Reporter) Task(text string, done, total int64, bytes bool) {
	r.sink.Status(Status{Text: text, Done: done, Total: total, Bytes: bytes})
}

// Error records a non-fatal error: the check could not run. Cancellation
// (Ctrl-C) is not an error of the check and is reported once by the caller.
func (r *Reporter) Error(err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	r.mu.Lock()
	r.errors = append(r.errors, report.Error{Module: r.module, Message: err.Error()})
	r.mu.Unlock()
	r.sink.Event(Event{Time: r.now(), Level: Error, Module: r.module, Message: err.Error()})
}

func (r *Reporter) log(l Level, format string, args ...any) {
	r.sink.Event(Event{Time: r.now(), Level: l, Module: r.module, Message: fmt.Sprintf(format, args...)})
}

// SetState saves a value in the report's state section for the next scan
// (drift baselines, log cursors, history). Keys are prefixed with the module name.
func (r *Reporter) SetState(key string, v any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		r.state = map[string]any{}
	}
	r.state[r.module+"."+key] = v
}

// StateKey returns the full key SetState uses, for Env.PrevState.
func (r *Reporter) StateKey(key string) string { return r.module + "." + key }

// Engine runs modules.
type Engine struct {
	Modules  []Module
	Sink     Sink
	Accepted map[string]finding.Acceptance
	Version  string
}

// Run executes all modules sequentially and returns the finalized report.
func (e *Engine) Run(ctx context.Context, env *Env) *report.Report {
	sink := e.Sink
	if sink == nil {
		sink = NopSink{}
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	start := env.Now()
	rep := &report.Report{
		Schema:    report.Schema,
		ID:        start.Format(report.IDFormat),
		Version:   e.Version,
		Host:      env.Host,
		StartedAt: start,
		Partial:   len(env.Opts.Modules) > 0 || len(env.Opts.Targets) > 0,
		Options: report.Options{
			DockerDeep: env.Opts.DockerDeep,
			FSDeep:     env.Opts.FSDeep,
			Offline:    env.Opts.Offline,
			Modules:    env.Opts.Modules,
			Targets:    env.Opts.Targets,
		},
	}
	if env.Run != nil {
		orig := env.Run
		env.Run = &statusRunner{Runner: orig, sink: sink}
		defer func() { env.Run = orig }()
	}
	ids := map[string]bool{}
	for i, m := range e.Modules {
		if ctx.Err() != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "scan interrupted: " + ctx.Err().Error()})
			break
		}
		r := &Reporter{module: m.Name(), sink: sink, now: env.Now, ids: ids}
		sink.ModuleStart(i+1, len(e.Modules), m.Name())
		mstart := time.Now()
		err := runModule(ctx, m, env, r)
		dur := time.Since(mstart)
		sink.Status(Status{})
		sink.ModuleEnd(m.Name(), dur)

		res := report.Module{Name: m.Name(), DurationMS: dur.Milliseconds()}
		var skip SkipError
		switch {
		case errors.As(err, &skip):
			res.Skipped = skip.Reason
			sink.Event(Event{Time: env.Now(), Level: Info, Module: m.Name(), Message: "skipped: " + skip.Reason})
		case err != nil:
			r.Error(err)
		}
		for _, f := range r.findings {
			if a, ok := e.Accepted[f.ID]; ok {
				a := a
				f.Accepted = &a
			}
			rep.Findings = append(rep.Findings, f)
		}
		rep.Passed = append(rep.Passed, r.passed...)
		rep.Errors = append(rep.Errors, r.errors...)
		for k, v := range r.state {
			if err := rep.SetState(k, v); err != nil {
				rep.Errors = append(rep.Errors, report.Error{Module: m.Name(), Message: "state " + k + ": " + err.Error()})
			}
		}
		res.Passed = len(r.passed)
		res.Findings = len(r.findings)
		res.Checks = res.Passed + res.Findings
		rep.Modules = append(rep.Modules, res)
	}
	rep.FinishedAt = env.Now()
	rep.DurationMS = rep.FinishedAt.Sub(start).Milliseconds()
	rep.Finalize(env.Previous)
	return rep
}

func runModule(ctx context.Context, m Module, env *Env, r *Reporter) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error in module %s: %v\n%s", m.Name(), p, debug.Stack())
		}
	}()
	return m.Run(ctx, env, r)
}
