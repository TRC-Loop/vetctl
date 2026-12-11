// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/config"
)

// TestExampleConfig uncomments every option in packaging/config.toml and
// checks that the result loads and validates.
func TestExampleConfig(t *testing.T) {
	data, err := os.ReadFile("../../packaging/config.toml")
	if err != nil {
		t.Fatal(err)
	}
	opt := regexp.MustCompile(`^# ?(\[|[a-z_]+ = |  "|\])`)
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if opt.MatchString(line) {
			line = strings.TrimPrefix(strings.TrimPrefix(line, "#"), " ")
		}
		out = append(out, line)
	}
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(strings.Join(out, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p, true)
	if err != nil {
		t.Fatalf("uncommented example does not load: %v\n%s", err, strings.Join(out, "\n"))
	}
	def := config.Default()
	if cfg.General.KeepScans != def.General.KeepScans || cfg.Feeds.TTL != def.Feeds.TTL || len(cfg.Filesystem.Paths) != len(def.Filesystem.Paths) {
		t.Errorf("example defaults differ from config.Default()")
	}
}

// TestExampleConfigIsDefault checks that the example as shipped, with its
// optional blocks still commented out, sets exactly the built-in defaults.
func TestExampleConfigIsDefault(t *testing.T) {
	cfg, err := config.Load("../../packaging/config.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Path = ""
	def := config.Default()
	// An empty list in the file and a nil default mean the same.
	norm := func(v any) string {
		b, _ := json.MarshalIndent(v, "", " ")
		return strings.ReplaceAll(string(b), "[]", "null")
	}
	got, want := norm(cfg), norm(def)
	if got != want {
		gl, wl := strings.Split(got, "\n"), strings.Split(want, "\n")
		for i := range min(len(gl), len(wl)) {
			if gl[i] != wl[i] {
				t.Fatalf("example differs from config.Default() at line %d:\n got %s\nwant %s", i+1, gl[i], wl[i])
			}
		}
		t.Fatal("example differs from config.Default()")
	}
}
