// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package rules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

func TestBuiltinRulesValid(t *testing.T) {
	rs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) < 30 {
		t.Fatalf("only %d builtin rules", len(rs))
	}
	seen := map[string]bool{}
	for _, r := range rs {
		if seen[r.ID] {
			t.Errorf("duplicate id %s", r.ID)
		}
		seen[r.ID] = true
		for _, s := range []string{r.Title, r.Finding, r.Description, r.FixNote} {
			if strings.ContainsAny(s, string([]rune{0x2013, 0x2014})) {
				t.Errorf("%s: contains an en or em dash", r.ID)
			}
		}
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"unknown key": `[[rule]]
id = "x"
module = "config"
title = "t"
severity = "low"
bogus = 1
[rule.path_absent]
path = "/x"`,
		"two checks": `[[rule]]
id = "x"
module = "config"
title = "t"
severity = "low"
[rule.path_absent]
path = "/x"
[rule.path_exists]
path = "/y"`,
		"bad severity": `[[rule]]
id = "x"
module = "config"
title = "t"
severity = "urgent"
[rule.path_absent]
path = "/x"`,
		"bad mode": `[[rule]]
id = "x"
module = "config"
title = "t"
severity = "low"
[rule.file_mode]
path = "/x"
max_mode = "0999"`,
	}
	for name, src := range cases {
		if _, err := Parse(name, []byte(src)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

type sink struct{ events []scan.Event }

func (s *sink) ModuleStart(int, int, string)    {}
func (s *sink) Progress(int, int)               {}
func (s *sink) Status(string)                   {}
func (s *sink) Event(e scan.Event)              { s.events = append(s.events, e) }
func (s *sink) ModuleEnd(string, time.Duration) {}

type onlyRules struct{ module string }

func (m onlyRules) Name() string        { return m.module }
func (m onlyRules) Description() string { return "" }
func (m onlyRules) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return RunFor(ctx, env, r, m.module)
}

func write(t *testing.T, root, p, data string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func TestRunForUserRules(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/vetctl/rules.d/custom.toml", `
[[rule]]
id = "custom-motd"
module = "custom"
title = "motd mentions monitoring"
finding = "motd does not mention monitoring"
severity = "low"
[rule.file_contains]
path = "/etc/motd"
regex = "monitored"
must_match = true

[[rule]]
id = "custom-sysctl"
module = "custom"
title = "ip_forward off"
finding = "ip_forward = {value}"
severity = "medium"
[rule.sysctl]
key = "net.ipv4.ip_forward"
expect = ["0"]

[[rule]]
id = "custom-sysctl-missing"
module = "custom"
title = "unknown key"
severity = "medium"
[rule.sysctl]
key = "net.nope"
expect = ["0"]

[[rule]]
id = "custom-mode"
module = "custom"
title = "secret not world readable"
finding = "secret mode {value}"
severity = "high"
[rule.file_mode]
path = "/etc/app/*.key"
max_mode = "0600"

[[rule]]
id = "custom-cmd"
module = "custom"
title = "tool says ok"
severity = "low"
[rule.command]
cmd = "tool"
args = ["status"]
expect_regex = "^ok$"

[[rule]]
id = "custom-sshd"
module = "custom"
title = "sshd ciphers"
finding = "weak: {value}"
severity = "medium"
[rule.sshd]
key = "ciphers"
forbid = ["aes128-cbc"]
`, 0o644)
	write(t, root, "/etc/motd", "welcome\n", 0o644)
	write(t, root, "/proc/sys/net/ipv4/ip_forward", "1\n", 0o644)
	write(t, root, "/etc/app/a.key", "k", 0o644)
	write(t, root, "/etc/app/b.key", "k", 0o600)

	fake := sysx.NewFake()
	fake.Set("tool status", "ok\n")
	fake.Set("sshd -T", "port 22\nciphers aes256-gcm@openssh.com,aes128-cbc\n")

	cfg := config.Default()
	cfg.Rules.Dir = "/etc/vetctl/rules.d"
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: fake, Host: host.Info{OS: host.OS{Family: host.FamilyDebian}}}
	s := &sink{}
	eng := &scan.Engine{Modules: []scan.Module{onlyRules{"custom"}}, Sink: s}
	rep := eng.Run(context.Background(), env)

	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.Check] = f
	}
	if f, ok := got["custom-motd"]; !ok || f.Title != "motd does not mention monitoring" {
		t.Errorf("motd: %+v", f)
	}
	if f, ok := got["custom-sysctl"]; !ok || f.Title != "ip_forward = 1" {
		t.Errorf("sysctl: %+v", f)
	}
	if f, ok := got["custom-mode"]; !ok || !strings.Contains(f.Detail, "a.key") || strings.Contains(f.Detail, "b.key") {
		t.Errorf("mode: %+v", f)
	}
	if f, ok := got["custom-sshd"]; !ok || f.Title != "weak: aes128-cbc" {
		t.Errorf("sshd: %+v", f)
	}
	if _, ok := got["custom-sysctl-missing"]; ok {
		t.Error("missing sysctl key should be not applicable")
	}
	passed := false
	for _, p := range rep.Passed {
		if p.Check == "custom-cmd" {
			passed = true
		}
	}
	if !passed {
		t.Errorf("command rule should pass, passed=%v errors=%v", rep.Passed, rep.Errors)
	}
}

func TestDisabledAndOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "o.toml"), []byte(`
[[rule]]
id = "sysctl-aslr"
module = "config"
title = "overridden"
severity = "low"
[rule.sysctl]
key = "kernel.randomize_va_space"
expect = ["1", "2"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := Load(dir, []string{"sshd-password-auth"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Get("sshd-password-auth"); ok {
		t.Error("disabled rule still loaded")
	}
	r, ok := set.Get("sysctl-aslr")
	if !ok || r.Title != "overridden" || r.Severity != finding.Low {
		t.Errorf("override not applied: %+v", r)
	}
}
