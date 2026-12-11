// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package fswalk

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

func TestIndex(t *testing.T) {
	root := t.TempDir()
	mk := func(p string, mode os.FileMode) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, mode); err != nil {
			t.Fatal(err)
		}
	}
	mk("srv/app/.env", 0o644)
	mk("srv/app/.env.example", 0o644)
	mk("srv/app/run.sh", 0o755)
	mk("srv/app/open.txt", 0o666)
	mk("srv/app/node_modules/x/.env", 0o644)
	mk("srv/skip/.env", 0o644)
	mk("home/u/.bash_history", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "home/u/.ssh"), 0o700); err != nil {
		t.Fatal(err)
	}

	w := &Walker{FS: sysx.FS{Root: root}, Roots: []string{"/srv", "/home", "/srv/app"}, ExcludePaths: []string{"/srv/skip"}}
	idx, err := w.Index(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	paths := func(es []Entry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.Path)
		}
		return out
	}
	if got := paths(idx.Secrets); len(got) != 1 || got[0] != "/srv/app/.env" {
		t.Errorf("secrets = %v", got)
	}
	if got := paths(idx.WorldWritable); len(got) != 1 || got[0] != "/srv/app/open.txt" {
		t.Errorf("world writable = %v", got)
	}
	if got := paths(idx.Histories); len(got) != 1 {
		t.Errorf("histories = %v", got)
	}
	if len(idx.SSHDirs) != 1 || idx.SSHDirs[0] != "/home/u/.ssh" {
		t.Errorf("ssh dirs = %v", idx.SSHDirs)
	}
}

func TestParseMounts(t *testing.T) {
	data := "/dev/sda1 / ext4 rw,relatime 0 0\nserver:/x /mnt/my\\040share nfs4 rw 0 0\n"
	m := ParseMounts(bufio.NewScanner(strings.NewReader(data)))
	if len(m) != 2 || m[1].Point != "/mnt/my share" || m[1].FSType != "nfs4" {
		t.Fatalf("got %+v", m)
	}
}
