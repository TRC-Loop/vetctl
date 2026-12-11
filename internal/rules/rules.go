// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package rules loads and evaluates simple checks written as TOML files.
//
// Rules ship inside the binary (internal/rules/builtin/*.toml) and can be
// added or overridden by the user in /etc/vetctl/rules.d/*.toml
// (rules.dir). A user rule with the same id as a shipped rule replaces it.
// Rules listed in rules.disabled are skipped.
//
// A rule file holds one or more [[rule]] tables:
//
//	[[rule]]
//	id          = "sshd-password-auth"     # unique, stable; part of the finding ID
//	module      = "config"                 # module that runs it: config, secrets, trust, ...
//	title       = "sshd: PasswordAuthentication no"  # shown when the check passes
//	finding     = "sshd: PasswordAuthentication {value}"  # shown when it fails; {value} is the actual value
//	severity    = "high"                   # low, medium, high, critical
//	description = "Password logins can be brute forced. Use keys."
//	fix         = ["sshd -t && systemctl reload ssh"]  # commands, optional
//	fix_diff    = "- PasswordAuthentication yes\n+ PasswordAuthentication no"  # optional
//	fix_note    = "Make sure key login works before reloading."  # optional
//	references  = ["https://man.openbsd.org/sshd_config#PasswordAuthentication"]
//	families    = ["debian", "rhel"]        # optional: debian, rhel, alpine, arch
//
//	# exactly one check table:
//	[rule.sshd]           # value from `sshd -T`
//	key    = "passwordauthentication"
//	expect = ["no"]       # allowed values; or forbid = [...] for comma separated lists; or min/max
//
// Check tables:
//
//	[rule.file_mode]      path (glob allowed), max_mode = "0640", owner, group, missing = "skip"|"pass"|"fail"
//	[rule.file_contains]  path (glob allowed), regex, must_match = true|false, missing = "skip"|"pass"|"fail"
//	[rule.sysctl]         key (e.g. "kernel.randomize_va_space"), expect = ["2"] or min / max
//	[rule.sshd]           key (lower case, as printed by sshd -T), expect, forbid, min, max
//	[rule.command]        cmd, args, expect_regex, expect_exit, missing = "skip"|"pass"|"fail"
//	[rule.path_exists]    path (glob allowed)
//	[rule.path_absent]    path (glob allowed)
//
// When the thing a rule checks does not exist (no sshd installed, unknown
// sysctl key, missing file with missing = "skip") the rule counts as not
// applicable: neither passed nor failed.
package rules

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

//go:embed builtin/*.toml
var builtinFS embed.FS

// Rule is one check.
type Rule struct {
	ID          string           `toml:"id"`
	Module      string           `toml:"module"`
	Title       string           `toml:"title"`
	Finding     string           `toml:"finding"`
	Severity    finding.Severity `toml:"severity"`
	Description string           `toml:"description"`
	Fix         []string         `toml:"fix"`
	FixDiff     string           `toml:"fix_diff"`
	FixNote     string           `toml:"fix_note"`
	References  []string         `toml:"references"`
	Families    []string         `toml:"families"`

	FileMode     *FileModeCheck     `toml:"file_mode"`
	FileContains *FileContainsCheck `toml:"file_contains"`
	Sysctl       *SysctlCheck       `toml:"sysctl"`
	SSHD         *SSHDCheck         `toml:"sshd"`
	Command      *CommandCheck      `toml:"command"`
	PathExists   *PathCheck         `toml:"path_exists"`
	PathAbsent   *PathCheck         `toml:"path_absent"`

	// Source is the file the rule was loaded from.
	Source string `toml:"-"`
}

// FileModeCheck checks permissions and ownership.
type FileModeCheck struct {
	Path    string `toml:"path"`
	MaxMode string `toml:"max_mode"`
	Owner   string `toml:"owner"`
	Group   string `toml:"group"`
	Missing string `toml:"missing"`

	maxMode fs.FileMode
}

// FileContainsCheck checks file content against a regular expression.
type FileContainsCheck struct {
	Path      string `toml:"path"`
	Regex     string `toml:"regex"`
	MustMatch bool   `toml:"must_match"`
	Missing   string `toml:"missing"`

	re *regexp.Regexp
}

// SysctlCheck checks a kernel parameter from /proc/sys.
type SysctlCheck struct {
	Key    string   `toml:"key"`
	Expect []string `toml:"expect"`
	Min    *int64   `toml:"min"`
	Max    *int64   `toml:"max"`
}

// SSHDCheck checks a value of `sshd -T`.
type SSHDCheck struct {
	Key    string   `toml:"key"`
	Expect []string `toml:"expect"`
	Forbid []string `toml:"forbid"`
	Min    *int64   `toml:"min"`
	Max    *int64   `toml:"max"`
}

// CommandCheck runs a command and checks its output or exit code.
type CommandCheck struct {
	Cmd         string   `toml:"cmd"`
	Args        []string `toml:"args"`
	ExpectRegex string   `toml:"expect_regex"`
	ExpectExit  *int     `toml:"expect_exit"`
	Missing     string   `toml:"missing"`

	re *regexp.Regexp
}

// PathCheck checks that a path exists or is absent.
type PathCheck struct {
	Path string `toml:"path"`
}

type ruleFile struct {
	Rule []Rule `toml:"rule"`
}

// Set is a loaded, validated collection of rules.
type Set struct {
	Rules []Rule
}

// ForModule returns the rules of one module, in id order.
func (s *Set) ForModule(module string) []Rule {
	var out []Rule
	for _, r := range s.Rules {
		if r.Module == module {
			out = append(out, r)
		}
	}
	return out
}

// Get returns a rule by id.
func (s *Set) Get(id string) (Rule, bool) {
	for _, r := range s.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Parse parses and validates one rule file.
func Parse(name string, data []byte) ([]Rule, error) {
	var rf ruleFile
	md, err := toml.Decode(string(data), &rf)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("%s: unknown keys: %s", name, strings.Join(keys, ", "))
	}
	var errs []error
	for i := range rf.Rule {
		rf.Rule[i].Source = name
		if err := rf.Rule[i].validate(); err != nil {
			id := rf.Rule[i].ID
			if id == "" {
				id = fmt.Sprintf("#%d", i+1)
			}
			errs = append(errs, fmt.Errorf("%s: rule %s: %w", name, id, err))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rf.Rule, nil
}

func validMissing(v string) bool { return v == "" || v == "skip" || v == "pass" || v == "fail" }

func (r *Rule) validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !idRe.MatchString(r.ID) {
		bad("id %q must be lower case letters, digits, '.', '_' or '-'", r.ID)
	}
	if r.Module == "" {
		bad("module is required")
	}
	if r.Title == "" {
		bad("title is required")
	}
	if r.Severity == finding.None {
		bad("severity is required (low, medium, high or critical)")
	}
	for _, f := range r.Families {
		if !slices.Contains([]string{"debian", "rhel", "alpine", "arch"}, f) {
			bad("unknown family %q (want debian, rhel, alpine or arch)", f)
		}
	}
	n := 0
	if c := r.FileMode; c != nil {
		n++
		if c.Path == "" {
			bad("file_mode.path is required")
		}
		if c.MaxMode == "" && c.Owner == "" && c.Group == "" {
			bad("file_mode needs max_mode, owner or group")
		}
		if c.MaxMode != "" {
			m, err := strconv.ParseUint(c.MaxMode, 8, 32)
			if err != nil || m > 0o7777 {
				bad("file_mode.max_mode %q is not an octal mode like \"0640\"", c.MaxMode)
			}
			c.maxMode = fs.FileMode(m)
		}
		if !validMissing(c.Missing) {
			bad("file_mode.missing must be skip, pass or fail")
		}
	}
	if c := r.FileContains; c != nil {
		n++
		if c.Path == "" || c.Regex == "" {
			bad("file_contains needs path and regex")
		}
		re, err := regexp.Compile("(?m)" + c.Regex)
		if err != nil {
			bad("file_contains.regex: %v", err)
		}
		c.re = re
		if !validMissing(c.Missing) {
			bad("file_contains.missing must be skip, pass or fail")
		}
	}
	if c := r.Sysctl; c != nil {
		n++
		if c.Key == "" {
			bad("sysctl.key is required")
		}
		if len(c.Expect) == 0 && c.Min == nil && c.Max == nil {
			bad("sysctl needs expect, min or max")
		}
	}
	if c := r.SSHD; c != nil {
		n++
		if c.Key == "" {
			bad("sshd.key is required")
		}
		c.Key = strings.ToLower(c.Key)
		if len(c.Expect) == 0 && len(c.Forbid) == 0 && c.Min == nil && c.Max == nil {
			bad("sshd needs expect, forbid, min or max")
		}
	}
	if c := r.Command; c != nil {
		n++
		if c.Cmd == "" {
			bad("command.cmd is required")
		}
		if c.ExpectRegex == "" && c.ExpectExit == nil {
			bad("command needs expect_regex or expect_exit")
		}
		if c.ExpectRegex != "" {
			re, err := regexp.Compile("(?m)" + c.ExpectRegex)
			if err != nil {
				bad("command.expect_regex: %v", err)
			}
			c.re = re
		}
		if !validMissing(c.Missing) {
			bad("command.missing must be skip, pass or fail")
		}
	}
	if c := r.PathExists; c != nil {
		n++
		if c.Path == "" {
			bad("path_exists.path is required")
		}
	}
	if c := r.PathAbsent; c != nil {
		n++
		if c.Path == "" {
			bad("path_absent.path is required")
		}
	}
	if n != 1 {
		bad("exactly one check table is required (found %d): file_mode, file_contains, sysctl, sshd, command, path_exists or path_absent", n)
	}
	return errors.Join(errs...)
}

// Builtin returns the rules shipped with vetctl.
func Builtin() ([]Rule, error) {
	entries, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		return nil, err
	}
	var out []Rule
	var errs []error
	for _, e := range entries {
		data, err := builtinFS.ReadFile("builtin/" + e.Name())
		if err != nil {
			return nil, err
		}
		rs, err := Parse("builtin/"+e.Name(), data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, rs...)
	}
	return out, errors.Join(errs...)
}

// Load returns shipped rules merged with user rules from dir (on the host
// filesystem, already mapped to the scan root by the caller), minus disabled ids.
// A missing dir is not an error. Invalid user files are reported in the
// returned error while all valid rules are still returned.
func Load(dir string, disabled []string) (*Set, error) {
	builtin, err := Builtin()
	if err != nil {
		return nil, fmt.Errorf("shipped rules are invalid (this is a bug): %w", err)
	}
	byID := map[string]Rule{}
	order := []string{}
	add := func(r Rule) {
		if _, ok := byID[r.ID]; !ok {
			order = append(order, r.ID)
		}
		byID[r.ID] = r
	}
	for _, r := range builtin {
		add(r)
	}
	var errs []error
	if dir != "" {
		files, gerr := filepath.Glob(filepath.Join(dir, "*.toml"))
		if gerr != nil {
			errs = append(errs, gerr)
		}
		sort.Strings(files)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			rs, err := Parse(f, data)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			for _, r := range rs {
				add(r)
			}
		}
	}
	set := &Set{}
	for _, id := range order {
		if slices.Contains(disabled, id) {
			continue
		}
		set.Rules = append(set.Rules, byID[id])
	}
	return set, errors.Join(errs...)
}
