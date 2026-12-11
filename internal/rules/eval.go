// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package rules

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Outcome of one rule.
type Outcome int

const (
	Skip Outcome = iota // not applicable
	Pass
	Fail
)

// Result is the evaluation of one rule.
type Result struct {
	Outcome Outcome
	Subject string // path, key or command the rule looked at
	Value   string // actual value, used for {value} in the finding title
	Detail  string // extra detail for the finding
	Err     error  // the check could not run
}

type loaded struct {
	set *Set
	err error // problems in user rule files; valid rules are still loaded
}

func shared(env *scan.Env) (*loaded, error) {
	v, err := env.Memo("rules.set", func() (any, error) {
		set, err := Load(env.FS.Path(env.Config.Rules.Dir), env.Config.Rules.Disabled)
		if set == nil {
			return nil, err
		}
		return &loaded{set: set, err: err}, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*loaded), nil
}

// Shared returns the rule set for this scan, loaded once.
func Shared(env *scan.Env) (*Set, error) {
	l, err := shared(env)
	if err != nil {
		return nil, err
	}
	return l.set, nil
}

// RunFor evaluates all rules of module and reports them through r.
func RunFor(ctx context.Context, env *scan.Env, r *scan.Reporter, module string) error {
	l, err := shared(env)
	if err != nil {
		return err
	}
	if l.err != nil {
		// Report broken user rule files once, from the first module that runs rules.
		first := false
		_, _ = env.Memo("rules.err.reported", func() (any, error) { first = true; return true, nil })
		if first {
			r.Error(fmt.Errorf("rules: %w", l.err))
		}
	}
	list := l.set.ForModule(module)
	r.AddTotal(len(list))
	reported := map[string]bool{}
	for _, rule := range list {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(rule.Families) > 0 && !slices.Contains(rule.Families, string(env.Host.OS.Family)) {
			r.Done()
			continue
		}
		res := Eval(ctx, env, rule)
		switch {
		case res.Err != nil:
			msg := res.Err.Error()
			if !reported[msg] {
				reported[msg] = true
				r.Error(fmt.Errorf("rule %s: %w", rule.ID, res.Err))
			}
			r.Done()
		case res.Outcome == Pass:
			r.Pass(rule.ID, rule.Title)
		case res.Outcome == Fail:
			r.Find(ToFinding(rule, res))
		default:
			r.Debug("rule %s not applicable", rule.ID)
			r.Done()
		}
	}
	return nil
}

// ToFinding converts a failed rule into a finding.
func ToFinding(rule Rule, res Result) finding.Finding {
	title := rule.Finding
	if title == "" {
		title = rule.Title + " (not met"
		if res.Value != "" {
			title += ": " + res.Value
		}
		title += ")"
	}
	title = strings.ReplaceAll(title, "{value}", res.Value)
	detail := rule.Description
	if res.Detail != "" {
		if detail != "" {
			detail += "\n\n"
		}
		detail += res.Detail
	}
	f := finding.Finding{
		Check:      rule.ID,
		Subject:    res.Subject,
		Severity:   rule.Severity,
		Title:      title,
		Detail:     detail,
		References: rule.References,
		Tags:       []string{"rule"},
		Evidence:   map[string]any{"rule_source": rule.Source},
	}
	if res.Value != "" {
		f.Evidence["value"] = res.Value
	}
	if len(rule.Fix) > 0 || rule.FixDiff != "" || rule.FixNote != "" {
		f.Fix = &finding.Fix{Commands: rule.Fix, Diff: rule.FixDiff, Note: rule.FixNote}
	}
	return f
}

// Eval evaluates one rule.
func Eval(ctx context.Context, env *scan.Env, rule Rule) Result {
	switch {
	case rule.FileMode != nil:
		return evalFileMode(env.FS, rule.FileMode)
	case rule.FileContains != nil:
		return evalFileContains(env.FS, rule.FileContains)
	case rule.Sysctl != nil:
		return evalSysctl(env.FS, rule.Sysctl)
	case rule.SSHD != nil:
		return evalSSHD(ctx, env, rule.SSHD)
	case rule.Command != nil:
		return evalCommand(ctx, env.Run, rule.Command)
	case rule.PathExists != nil:
		m, _ := glob(env.FS, rule.PathExists.Path)
		if len(m) > 0 {
			return Result{Outcome: Pass, Subject: rule.PathExists.Path}
		}
		return Result{Outcome: Fail, Subject: rule.PathExists.Path, Value: "missing"}
	case rule.PathAbsent != nil:
		m, _ := glob(env.FS, rule.PathAbsent.Path)
		if len(m) == 0 {
			return Result{Outcome: Pass, Subject: rule.PathAbsent.Path}
		}
		return Result{Outcome: Fail, Subject: rule.PathAbsent.Path, Value: strings.Join(m, ", ")}
	}
	return Result{Err: errors.New("rule has no check")}
}

func glob(fsys sysx.FS, p string) ([]string, error) {
	if !strings.ContainsAny(p, "*?[") {
		if fsys.Exists(p) {
			return []string{p}, nil
		}
		return nil, nil
	}
	return fsys.Glob(p)
}

func missingOutcome(v, subject string) Result {
	switch v {
	case "pass":
		return Result{Outcome: Pass, Subject: subject}
	case "fail":
		return Result{Outcome: Fail, Subject: subject, Value: "missing"}
	}
	return Result{Outcome: Skip, Subject: subject}
}

func evalFileMode(fsys sysx.FS, c *FileModeCheck) Result {
	files, err := glob(fsys, c.Path)
	if err != nil {
		return Result{Err: err}
	}
	if len(files) == 0 {
		return missingOutcome(c.Missing, c.Path)
	}
	var users, groups map[string]int
	if c.Owner != "" {
		if accts, err := ReadPasswd(fsys); err == nil {
			users = map[string]int{}
			for _, a := range accts {
				users[a.Name] = a.UID
			}
		}
	}
	if c.Group != "" {
		groups, _ = ReadGroups(fsys)
	}
	var problems []string
	var values []string
	for _, f := range files {
		st, err := fsys.Stat(f)
		if err != nil {
			continue
		}
		mode := unixMode(st.Mode())
		var bad []string
		if c.MaxMode != "" && mode&^uint32(c.maxMode) != 0 {
			bad = append(bad, fmt.Sprintf("mode %04o, want at most %s", mode, c.MaxMode))
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			if c.Owner != "" {
				if want, ok := lookupID(c.Owner, users); ok && int(sys.Uid) != want {
					bad = append(bad, fmt.Sprintf("owner uid %d, want %s", sys.Uid, c.Owner))
				}
			}
			if c.Group != "" {
				if want, ok := lookupID(c.Group, groups); ok && int(sys.Gid) != want {
					bad = append(bad, fmt.Sprintf("group gid %d, want %s", sys.Gid, c.Group))
				}
			}
		}
		if len(bad) > 0 {
			problems = append(problems, f+": "+strings.Join(bad, ", "))
			values = append(values, fmt.Sprintf("%04o", mode))
		}
	}
	if len(problems) == 0 {
		return Result{Outcome: Pass, Subject: c.Path}
	}
	return Result{Outcome: Fail, Subject: c.Path, Value: strings.Join(dedupe(values), ", "), Detail: strings.Join(problems, "\n")}
}

// unixMode converts a Go file mode to the classic octal permission bits.
func unixMode(m fs.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return v
}

func dedupe(in []string) []string {
	var out []string
	for _, v := range in {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func evalFileContains(fsys sysx.FS, c *FileContainsCheck) Result {
	files, err := glob(fsys, c.Path)
	if err != nil {
		return Result{Err: err}
	}
	if len(files) == 0 {
		return missingOutcome(c.Missing, c.Path)
	}
	var matches []string
	for _, f := range files {
		b, err := fsys.ReadFile(f)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				return Result{Err: fmt.Errorf("%s: %w", f, err)}
			}
			continue
		}
		if loc := c.re.Find(b); loc != nil {
			matches = append(matches, f+": "+strings.TrimSpace(string(loc)))
		}
	}
	found := len(matches) > 0
	if found == c.MustMatch {
		return Result{Outcome: Pass, Subject: c.Path}
	}
	if c.MustMatch {
		return Result{Outcome: Fail, Subject: c.Path, Value: "not set"}
	}
	val := matches[0]
	if i := strings.Index(val, ": "); i >= 0 {
		val = val[i+2:]
	}
	return Result{Outcome: Fail, Subject: c.Path, Value: val, Detail: "Matched:\n" + strings.Join(matches, "\n")}
}

func evalSysctl(fsys sysx.FS, c *SysctlCheck) Result {
	p := "/proc/sys/" + strings.ReplaceAll(c.Key, ".", "/")
	b, err := fsys.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{Outcome: Skip, Subject: c.Key}
		}
		return Result{Err: fmt.Errorf("sysctl %s: %w", c.Key, err)}
	}
	val := strings.Join(strings.Fields(string(b)), " ")
	ok := checkValue(val, c.Expect, nil, c.Min, c.Max)
	res := Result{Subject: c.Key, Value: val, Outcome: Fail}
	if ok {
		res.Outcome = Pass
	}
	return res
}

func checkValue(val string, expect, forbid []string, minV, maxV *int64) bool {
	if len(expect) > 0 && !slices.ContainsFunc(expect, func(e string) bool { return strings.EqualFold(e, val) }) {
		return false
	}
	if len(forbid) > 0 {
		for item := range strings.SplitSeq(val, ",") {
			item = strings.TrimSpace(item)
			if slices.ContainsFunc(forbid, func(f string) bool { return strings.EqualFold(f, item) }) {
				return false
			}
		}
	}
	if minV != nil || maxV != nil {
		first, _, _ := strings.Cut(val, " ")
		n, err := strconv.ParseInt(first, 10, 64)
		if err != nil {
			return false
		}
		if minV != nil && n < *minV {
			return false
		}
		if maxV != nil && n > *maxV {
			return false
		}
	}
	return true
}

func evalSSHD(ctx context.Context, env *scan.Env, c *SSHDCheck) Result {
	cfg, err := SSHD(ctx, env)
	if errors.Is(err, ErrNoSSHD) {
		return Result{Outcome: Skip, Subject: c.Key}
	}
	if err != nil {
		return Result{Err: err}
	}
	vals, ok := cfg[c.Key]
	if !ok {
		return Result{Outcome: Skip, Subject: c.Key}
	}
	val := strings.Join(vals, ",")
	res := Result{Subject: c.Key, Value: val, Outcome: Fail}
	if checkValue(val, c.Expect, c.Forbid, c.Min, c.Max) {
		res.Outcome = Pass
	} else if len(c.Forbid) > 0 {
		var bad []string
		for item := range strings.SplitSeq(val, ",") {
			if slices.ContainsFunc(c.Forbid, func(f string) bool { return strings.EqualFold(f, strings.TrimSpace(item)) }) {
				bad = append(bad, item)
			}
		}
		res.Value = strings.Join(bad, ",")
	}
	return res
}

func evalCommand(ctx context.Context, run sysx.Runner, c *CommandCheck) Result {
	subject := strings.TrimSpace(c.Cmd + " " + strings.Join(c.Args, " "))
	out, err := run.Run(ctx, c.Cmd, c.Args...)
	if errors.Is(err, sysx.ErrNotFound) {
		return missingOutcome(c.Missing, subject)
	}
	if err != nil {
		return Result{Err: err}
	}
	if c.ExpectExit != nil && out.ExitCode != *c.ExpectExit {
		return Result{Outcome: Fail, Subject: subject, Value: fmt.Sprintf("exit %d", out.ExitCode)}
	}
	if c.re != nil && !c.re.Match(out.Stdout) {
		first, _, _ := strings.Cut(strings.TrimSpace(string(out.Stdout)), "\n")
		return Result{Outcome: Fail, Subject: subject, Value: first}
	}
	return Result{Outcome: Pass, Subject: subject}
}

// CoveredPaths returns the paths checked by loaded file_mode rules, so Go
// checks can avoid reporting the same file twice.
func (s *Set) CoveredPaths() []string {
	var out []string
	for _, r := range s.Rules {
		if r.FileMode != nil {
			out = append(out, path.Clean(r.FileMode.Path))
		}
	}
	return out
}
