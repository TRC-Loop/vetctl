// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package report defines the versioned JSON scan report (schema 2).
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
)

// Schema is the current report schema version. It only changes when a
// field is removed, renamed or retyped; new fields keep the version.
// Schema 2 removed the "fix" object from findings.
const Schema = 2

// oldestSchema is the oldest report schema Load still reads. Schema 1
// reports load fine: their "fix" objects are ignored.
const oldestSchema = 1

// IDFormat is the time layout used for report IDs and file names.
const IDFormat = "2006-01-02T15-04-05"

// Report is one scan.
type Report struct {
	Schema     int       `json:"schema"`
	ID         string    `json:"id"`
	Version    string    `json:"vetctl_version"`
	Host       host.Info `json:"host"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`
	Options    Options   `json:"options"`
	// Partial is true for scans limited to some modules or software. Partial
	// scans are kept in history but never used as the baseline for the next scan.
	Partial  bool                       `json:"partial"`
	Modules  []Module                   `json:"modules"`
	Findings []finding.Finding          `json:"findings"`
	Passed   []finding.Check            `json:"passed"`
	Summary  Summary                    `json:"summary"`
	Changes  Changes                    `json:"changes"`
	Errors   []Error                    `json:"errors"`
	State    map[string]json.RawMessage `json:"state,omitempty"`
}

// Options records the flags a scan ran with.
type Options struct {
	DockerDeep bool     `json:"docker_deep"`
	FSDeep     bool     `json:"fs_deep"`
	Offline    bool     `json:"offline"`
	Modules    []string `json:"modules,omitempty"`
	Targets    []string `json:"targets,omitempty"`
}

// Module is the per module result.
type Module struct {
	Name       string `json:"name"`
	Checks     int    `json:"checks"`
	Passed     int    `json:"passed"`
	Findings   int    `json:"findings"`
	DurationMS int64  `json:"duration_ms"`
	Skipped    string `json:"skipped,omitempty"`
}

// Summary counts active (not accepted) findings.
type Summary struct {
	finding.Counts
	Passed   int `json:"passed"`
	Accepted int `json:"accepted"`
}

// Changes lists finding IDs that appeared or disappeared since the previous scan.
type Changes struct {
	Previous string   `json:"previous,omitempty"`
	New      []string `json:"new"`
	Resolved []string `json:"resolved"`
}

// Error is a non-fatal problem during a scan.
type Error struct {
	Module  string `json:"module,omitempty"`
	Message string `json:"message"`
}

// Active returns findings that are not accepted.
func (r *Report) Active() []finding.Finding {
	var out []finding.Finding
	for _, f := range r.Findings {
		if f.Accepted == nil {
			out = append(out, f)
		}
	}
	return out
}

// Find returns the finding with the given ID or ID prefix.
func (r *Report) Find(id string) (finding.Finding, bool) {
	for _, f := range r.Findings {
		if f.ID == id {
			return f, true
		}
	}
	var match []finding.Finding
	for _, f := range r.Findings {
		if len(id) >= 3 && len(f.ID) >= len(id) && f.ID[:len(id)] == id {
			match = append(match, f)
		}
	}
	if len(match) == 1 {
		return match[0], true
	}
	return finding.Finding{}, false
}

// Recount recomputes the summary, e.g. after acceptances changed.
func (r *Report) Recount() {
	r.Summary = Summary{Passed: len(r.Passed)}
	for _, f := range r.Findings {
		if f.Accepted != nil {
			r.Summary.Accepted++
			continue
		}
		r.Summary.Add(f.Severity)
	}
}

// Finalize computes the summary and the changes against prev.
func (r *Report) Finalize(prev *Report) {
	r.Recount()
	finding.Sort(r.Findings)
	r.Changes = Diff(prev, r)
	if r.Partial {
		// A partial scan did not look at everything, so absence proves nothing.
		r.Changes.Resolved = []string{}
	}
	if r.Errors == nil {
		r.Errors = []Error{}
	}
	if r.Passed == nil {
		r.Passed = []finding.Check{}
	}
	if r.Findings == nil {
		r.Findings = []finding.Finding{}
	}
}

// Diff returns the active finding IDs new in cur and resolved since prev.
func Diff(prev, cur *Report) Changes {
	ch := Changes{New: []string{}, Resolved: []string{}}
	curIDs := map[string]bool{}
	for _, f := range cur.Active() {
		curIDs[f.ID] = true
	}
	if prev == nil {
		for id := range curIDs {
			ch.New = append(ch.New, id)
		}
		slices.Sort(ch.New)
		return ch
	}
	ch.Previous = prev.ID
	prevIDs := map[string]bool{}
	for _, f := range prev.Active() {
		prevIDs[f.ID] = true
		if !curIDs[f.ID] {
			ch.Resolved = append(ch.Resolved, f.ID)
		}
	}
	for id := range curIDs {
		if !prevIDs[id] {
			ch.New = append(ch.New, id)
		}
	}
	slices.Sort(ch.New)
	slices.Sort(ch.Resolved)
	return ch
}

// SetState stores a JSON encodable value under key.
func (r *Report) SetState(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if r.State == nil {
		r.State = map[string]json.RawMessage{}
	}
	r.State[key] = b
	return nil
}

// GetState decodes the value stored under key into v. It returns false when
// the key is missing or r is nil.
func (r *Report) GetState(key string, v any) bool {
	if r == nil || r.State == nil {
		return false
	}
	raw, ok := r.State[key]
	if !ok {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}

// Load reads a report file.
func Load(path string) (*Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.Schema < oldestSchema || r.Schema > Schema {
		return nil, fmt.Errorf("%s: unsupported report schema %d (this vetctl reads schema %d to %d)", path, r.Schema, oldestSchema, Schema)
	}
	return &r, nil
}

// WriteFile writes JSON atomically: a temp file in the same directory, then rename.
func WriteFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return AtomicWrite(path, data, perm)
}

// AtomicWrite writes data to path via a temp file and rename.
func AtomicWrite(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
