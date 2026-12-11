// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package finding defines findings, passed checks and severities.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity of a finding. The zero value means "none" and is used for passed checks.
type Severity int

const (
	None Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"none", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < None || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// Upper returns the severity in upper case, as used in terminal output.
func (s Severity) Upper() string { return strings.ToUpper(s.String()) }

// ParseSeverity parses a severity name (case insensitive).
func ParseSeverity(v string) (Severity, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	for i, n := range severityNames {
		if n == v {
			return Severity(i), nil
		}
	}
	return None, fmt.Errorf("unknown severity %q (want low, medium, high or critical)", v)
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Raise returns s increased by n steps, capped at Critical.
func (s Severity) Raise(n int) Severity {
	return max(min(s+Severity(n), Critical), Low)
}

// Fix describes how to remediate a finding.
type Fix struct {
	Commands []string `json:"commands,omitempty"`
	Diff     string   `json:"diff,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// Empty reports whether the fix carries no information.
func (f *Fix) Empty() bool {
	return f == nil || (len(f.Commands) == 0 && f.Diff == "" && f.Note == "")
}

// Acceptance records that a finding's risk has been accepted.
type Acceptance struct {
	Reason  string     `json:"reason"`
	By      string     `json:"by,omitempty"`
	Created time.Time  `json:"created"`
	Expires *time.Time `json:"expires,omitempty"`
}

// Finding is a single problem detected by a module.
type Finding struct {
	ID         string         `json:"id"`
	Module     string         `json:"module"`
	Check      string         `json:"check"`
	Subject    string         `json:"subject,omitempty"`
	Severity   Severity       `json:"severity"`
	Title      string         `json:"title"`
	Detail     string         `json:"detail,omitempty"`
	Fix        *Fix           `json:"fix,omitempty"`
	References []string       `json:"references,omitempty"`
	Tags       []string       `json:"tags,omitempty"`
	Evidence   map[string]any `json:"evidence,omitempty"`
	Accepted   *Acceptance    `json:"accepted,omitempty"`
}

// MakeID derives the short, stable finding ID from module, check and subject.
func MakeID(module, check, subject string) string {
	sum := sha256.Sum256([]byte(module + "\x00" + check + "\x00" + subject))
	return hex.EncodeToString(sum[:])[:6]
}

// EnsureID fills in the ID if it is empty.
func (f *Finding) EnsureID() {
	if f.ID == "" {
		f.ID = MakeID(f.Module, f.Check, f.Subject)
	}
}

// Check is a passed check.
type Check struct {
	Module string `json:"module"`
	Check  string `json:"check"`
	Title  string `json:"title"`
}

// Counts holds per severity counts.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Add counts one finding of severity s.
func (c *Counts) Add(s Severity) {
	switch s {
	case Critical:
		c.Critical++
	case High:
		c.High++
	case Medium:
		c.Medium++
	case Low:
		c.Low++
	}
}

// Total returns the number of findings counted.
func (c Counts) Total() int { return c.Critical + c.High + c.Medium + c.Low }

// Max returns the highest severity with a non-zero count.
func (c Counts) Max() Severity {
	switch {
	case c.Critical > 0:
		return Critical
	case c.High > 0:
		return High
	case c.Medium > 0:
		return Medium
	case c.Low > 0:
		return Low
	}
	return None
}

// Sort orders findings by module, then severity (highest first), then title.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Module != fs[j].Module {
			return fs[i].Module < fs[j].Module
		}
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		return fs[i].Title < fs[j].Title
	})
}

// SortBySeverity orders findings by severity (highest first), then module and title.
func SortBySeverity(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		if fs[i].Module != fs[j].Module {
			return fs[i].Module < fs[j].Module
		}
		return fs[i].Title < fs[j].Title
	})
}

// MarshalIndent is a helper for pretty JSON.
func MarshalIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
