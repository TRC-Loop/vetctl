// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package canary

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

func TestCreateAndCheck(t *testing.T) {
	root := t.TempDir()
	fsys := sysx.FS{Root: root}
	// An existing user file must not be overwritten.
	if err := os.MkdirAll(filepath.Join(root, "/var/backups"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "/var/backups/db-credentials.txt"), []byte("real"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, skipped, err := Create(fsys, Paths([]string{"/srv/secret.txt"}), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || len(skipped) != 1 || skipped[0] != "/var/backups/db-credentials.txt" {
		t.Fatalf("entries=%d skipped=%v", len(entries), skipped)
	}
	stateDir := filepath.Join(root, "state")
	if err := Save(stateDir, entries); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(stateDir)
	if err != nil || len(loaded) != 3 {
		t.Fatalf("load: %v %d", err, len(loaded))
	}
	for _, r := range Check(fsys, loaded) {
		if r.Status != OK {
			t.Errorf("%s: %s", r.Entry.Path, r.Status)
		}
	}

	// Modify one, delete another.
	mod := filepath.Join(root, "/etc/vetctl/canary/passwords.txt")
	if err := os.WriteFile(mod, []byte("changed content that is longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "/srv/secret.txt")); err != nil {
		t.Fatal(err)
	}
	got := map[string]Status{}
	for _, r := range Check(fsys, loaded) {
		got[r.Entry.Path] = r.Status
	}
	if got["/etc/vetctl/canary/passwords.txt"] != Modified || got["/srv/secret.txt"] != Missing {
		t.Errorf("got %v", got)
	}

	// Recorded canaries are recreated.
	again, skipped, err := Create(fsys, []string{"/srv/secret.txt", "/etc/vetctl/canary/passwords.txt"}, loaded, time.Now())
	if err != nil || len(again) != 2 || len(skipped) != 0 {
		t.Fatalf("recreate: %v %d %v", err, len(again), skipped)
	}
}
