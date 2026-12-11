// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package store manages scan history and accepted risks on disk.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
)

// ErrNoScans is returned when no scan has been saved yet.
var ErrNoScans = errors.New("no scans found")

// Store is the scan directory plus the state directory.
type Store struct {
	ReportDir string
	StateDir  string
	Keep      int
}

// List returns report file paths, oldest first.
func (s Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.ReportDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.Type().IsRegular() && strings.HasSuffix(n, ".json") && !strings.HasPrefix(n, ".") {
			out = append(out, filepath.Join(s.ReportDir, n))
		}
	}
	slices.Sort(out) // names are timestamps
	return out, nil
}

// Latest returns the most recent report.
func (s Store) Latest() (*report.Report, error) {
	rs, err := s.Recent(1)
	if err != nil {
		return nil, err
	}
	return rs[0], nil
}

// Recent returns up to n full (not partial) reports, newest first.
// Unreadable files are skipped.
func (s Store) Recent(n int) ([]*report.Report, error) { return s.recent(n, false) }

// RecentAll is Recent including partial scans.
func (s Store) RecentAll(n int) ([]*report.Report, error) { return s.recent(n, true) }

func (s Store) recent(n int, partial bool) ([]*report.Report, error) {
	paths, err := s.List()
	if err != nil {
		return nil, err
	}
	var out []*report.Report
	for i := len(paths) - 1; i >= 0 && len(out) < n; i-- {
		r, err := report.Load(paths[i])
		if err != nil || (r.Partial && !partial) {
			continue
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, ErrNoScans
	}
	return out, nil
}

// Get loads a report by ID, file name or path.
func (s Store) Get(ref string) (*report.Report, error) {
	if strings.ContainsRune(ref, os.PathSeparator) {
		return report.Load(ref)
	}
	ref = strings.TrimSuffix(ref, ".json")
	p := filepath.Join(s.ReportDir, ref+".json")
	r, err := report.Load(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("scan %q not found in %s", ref, s.ReportDir)
	}
	return r, err
}

// Save writes the report and prunes old ones. It returns the file path.
func (s Store) Save(r *report.Report) (string, error) {
	if err := os.MkdirAll(s.ReportDir, 0o750); err != nil {
		return "", err
	}
	p := filepath.Join(s.ReportDir, r.ID+".json")
	if err := report.WriteFile(p, r, 0o640); err != nil {
		return "", err
	}
	return p, s.Prune()
}

// Prune deletes the oldest reports beyond Keep.
func (s Store) Prune() error {
	if s.Keep <= 0 {
		return nil
	}
	paths, err := s.List()
	if err != nil {
		return err
	}
	var errs []error
	for len(paths) > s.Keep {
		if err := os.Remove(paths[0]); err != nil {
			errs = append(errs, err)
		}
		paths = paths[1:]
	}
	return errors.Join(errs...)
}

// Accepted is one accepted risk.
type Accepted struct {
	ID string `json:"id"`
	finding.Acceptance
	Title string `json:"title,omitempty"`
}

type acceptedFile struct {
	Schema   int        `json:"schema"`
	Accepted []Accepted `json:"accepted"`
}

func (s Store) acceptedPath() string { return filepath.Join(s.StateDir, "accepted.json") }

// LoadAccepted returns all accepted risks, including expired ones.
func (s Store) LoadAccepted() ([]Accepted, error) {
	data, err := os.ReadFile(s.acceptedPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f acceptedFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", s.acceptedPath(), err)
	}
	return f.Accepted, nil
}

// SaveAccepted writes the accepted risk list.
func (s Store) SaveAccepted(list []Accepted) error {
	if err := os.MkdirAll(s.StateDir, 0o750); err != nil {
		return err
	}
	if list == nil {
		list = []Accepted{}
	}
	return report.WriteFile(s.acceptedPath(), acceptedFile{Schema: 1, Accepted: list}, 0o640)
}

// ActiveAcceptances maps finding ID to acceptance for entries not expired at now.
func ActiveAcceptances(list []Accepted, now time.Time) map[string]finding.Acceptance {
	out := map[string]finding.Acceptance{}
	for _, a := range list {
		if a.Expires != nil && !a.Expires.After(now) {
			continue
		}
		out[a.ID] = a.Acceptance
	}
	return out
}
