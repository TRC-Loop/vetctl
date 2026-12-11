// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package canary creates decoy files and detects when they are touched.
//
// Canary files look like forgotten credentials. Nothing legitimate should
// ever read them, so any access, change or deletion is a strong signal of an
// intruder looking around. vetctl never reads canary contents during a scan,
// so its own checks do not trip them: it compares metadata recorded at
// creation (size, mtime, ctime, atime) instead.
package canary

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// DefaultPaths are the canaries created by `vetctl canary create`.
var DefaultPaths = []string{
	"/etc/vetctl/canary/passwords.txt",
	"/root/.aws/credentials.bak",
	"/var/backups/db-credentials.txt",
}

// StateFile is the name of the canary state file in general.state_dir.
const StateFile = "canaries.json"

// Entry is a recorded canary.
type Entry struct {
	Path    string    `json:"path"`
	SHA256  string    `json:"sha256"`
	Size    int64     `json:"size"`
	Mode    uint32    `json:"mode"`
	MTime   time.Time `json:"mtime"`
	CTime   time.Time `json:"ctime"`
	ATime   time.Time `json:"atime"`
	Created time.Time `json:"created"`
}

type stateFile struct {
	Schema   int     `json:"schema"`
	Canaries []Entry `json:"canaries"`
}

// Paths returns the default canaries plus configured extra paths.
func Paths(extra []string) []string {
	out := slices.Clone(DefaultPaths)
	for _, p := range extra {
		p = filepath.Clean(p)
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Load reads the recorded canaries. A missing file returns no entries.
func Load(stateDir string) ([]Entry, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s stateFile
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", StateFile, err)
	}
	return s.Canaries, nil
}

// Save writes the recorded canaries atomically.
func Save(stateDir string, entries []Entry) error {
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return err
	}
	if entries == nil {
		entries = []Entry{}
	}
	return report.WriteFile(filepath.Join(stateDir, StateFile), stateFile{Schema: 1, Canaries: entries}, 0o600)
}

// content returns plausible decoy content for a canary path.
func content(path string) []byte {
	tok := func(n int) string {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	switch filepath.Base(path) {
	case "credentials.bak":
		return fmt.Appendf(nil, "[default]\naws_access_key_id = AKIA%s\naws_secret_access_key = %s\n", upper(tok(8)), tok(20))
	default:
		return fmt.Appendf(nil, "# database and admin accounts, do not share\nroot:%s\nadmin:%s\nbackup:%s\npostgres://app:%s@db.internal:5432/app\n",
			tok(8), tok(8), tok(8), tok(12))
	}
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// Create writes canary files below fsys and returns their entries. Existing
// files at a path are left untouched (and not recorded) unless they are
// already recorded canaries, which are recreated.
func Create(fsys sysx.FS, paths []string, known []Entry, now time.Time) ([]Entry, []string, error) {
	var out []Entry
	var skipped []string
	for _, p := range paths {
		real := fsys.Path(p)
		isKnown := slices.ContainsFunc(known, func(e Entry) bool { return e.Path == p })
		if _, err := os.Lstat(real); err == nil && !isKnown {
			skipped = append(skipped, p)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
			return out, skipped, err
		}
		data := content(p)
		if err := report.AtomicWrite(real, data, 0o600); err != nil {
			return out, skipped, err
		}
		sum := sha256.Sum256(data)
		e := Entry{Path: p, SHA256: hex.EncodeToString(sum[:]), Created: now}
		if err := fill(real, &e); err != nil {
			return out, skipped, err
		}
		out = append(out, e)
	}
	return out, skipped, nil
}

func fill(real string, e *Entry) error {
	fi, err := os.Lstat(real)
	if err != nil {
		return err
	}
	e.Size = fi.Size()
	e.Mode = uint32(fi.Mode().Perm())
	e.MTime = fi.ModTime()
	e.ATime, e.CTime = times(fi)
	return nil
}

// Status of one canary.
type Status string

const (
	OK       Status = "ok"
	Missing  Status = "missing"
	Modified Status = "modified"
	Accessed Status = "accessed"
	Changed  Status = "changed" // metadata only: owner, mode, links
)

// Result is the outcome of checking one canary.
type Result struct {
	Entry  Entry  `json:"entry"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Check compares canaries against their recorded metadata without reading
// their content.
func Check(fsys sysx.FS, entries []Entry) []Result {
	var out []Result
	for _, e := range entries {
		out = append(out, checkOne(fsys, e))
	}
	return out
}

func checkOne(fsys sysx.FS, e Entry) Result {
	real := fsys.Path(e.Path)
	var cur Entry
	if err := fill(real, &cur); err != nil {
		return Result{Entry: e, Status: Missing, Detail: "file was deleted or moved"}
	}
	switch {
	case cur.Size != e.Size || !cur.MTime.Equal(e.MTime):
		return Result{Entry: e, Status: Modified, Detail: fmt.Sprintf("modified at %s", cur.MTime.Format(time.RFC3339))}
	case cur.ATime.After(e.ATime) && !cur.ATime.IsZero():
		return Result{Entry: e, Status: Accessed, Detail: fmt.Sprintf("read at %s", cur.ATime.Format(time.RFC3339))}
	case cur.Mode != e.Mode || cur.CTime.After(e.CTime):
		return Result{Entry: e, Status: Changed, Detail: fmt.Sprintf("metadata changed at %s", cur.CTime.Format(time.RFC3339))}
	}
	return Result{Entry: e, Status: OK}
}
