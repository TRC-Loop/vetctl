// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/ui"
)

// Drift is the difference between two scans.
type Drift struct {
	From     string                `json:"from"`
	To       string                `json:"to"`
	New      []finding.Finding     `json:"new"`
	Resolved []finding.Finding     `json:"resolved"`
	State    map[string]StateDrift `json:"state"`
}

// StateDrift lists items added to or removed from one state list.
type StateDrift struct {
	Added   []json.RawMessage `json:"added"`
	Removed []json.RawMessage `json:"removed"`
}

// ComputeDrift compares two reports: findings by ID, state lists by item.
func ComputeDrift(from, to *report.Report) Drift {
	d := Drift{From: from.ID, To: to.ID, New: []finding.Finding{}, Resolved: []finding.Finding{}, State: map[string]StateDrift{}}
	fromIDs, toIDs := map[string]bool{}, map[string]bool{}
	for _, f := range from.Active() {
		fromIDs[f.ID] = true
	}
	for _, f := range to.Active() {
		toIDs[f.ID] = true
		if !fromIDs[f.ID] {
			d.New = append(d.New, f)
		}
	}
	for _, f := range from.Active() {
		if !toIDs[f.ID] {
			d.Resolved = append(d.Resolved, f)
		}
	}
	keys := map[string]bool{}
	for k := range from.State {
		keys[k] = true
	}
	for k := range to.State {
		keys[k] = true
	}
	for k := range keys {
		a, aok := asList(from.State[k])
		b, bok := asList(to.State[k])
		if !aok && !bok {
			continue
		}
		added, removed := setDiff(a, b)
		if len(added)+len(removed) > 0 {
			d.State[k] = StateDrift{Added: added, Removed: removed}
		}
	}
	return d
}

func asList(raw json.RawMessage) ([]json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var l []json.RawMessage
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, false
	}
	return l, true
}

func setDiff(a, b []json.RawMessage) (added, removed []json.RawMessage) {
	canon := func(r json.RawMessage) string {
		var v any
		if json.Unmarshal(r, &v) != nil {
			return string(r)
		}
		c, _ := json.Marshal(v) // map keys are sorted
		return string(c)
	}
	as, bs := map[string]bool{}, map[string]bool{}
	for _, x := range a {
		as[canon(x)] = true
	}
	for _, x := range b {
		bs[canon(x)] = true
	}
	for _, x := range b {
		if c := canon(x); !as[c] {
			added = append(added, json.RawMessage(c))
			as[c] = true
		}
	}
	for _, x := range a {
		if c := canon(x); !bs[c] {
			removed = append(removed, json.RawMessage(c))
			bs[c] = true
		}
	}
	return added, removed
}

func newDiffCmd(a *app) *cobra.Command {
	var from, to string
	c := &cobra.Command{
		Use:   "diff",
		Short: "Show drift since the previous scan",
		Long: `Compare the last two full scans (or any two with --from and --to): new and
resolved findings, plus added and removed items in tracked state such as
listening ports, users, SUID binaries, cron jobs, systemd units and
authorized keys.`,
		Example: `  vetctl diff
  vetctl diff --from 2026-12-01T03-00-00
  vetctl diff --json | jq '.state'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := a.config(); err != nil {
				return err
			}
			st := a.store("")
			var fr, tr *report.Report
			var err error
			if to != "" {
				if tr, err = st.Get(to); err != nil {
					return exitcode.Wrap(exitcode.NotFound, "SCAN_NOT_FOUND", err, "vetctl history")
				}
			}
			if from != "" {
				if fr, err = st.Get(from); err != nil {
					return exitcode.Wrap(exitcode.NotFound, "SCAN_NOT_FOUND", err, "vetctl history")
				}
			}
			if fr == nil || tr == nil {
				rs, _ := st.Recent(2)
				if tr == nil && len(rs) > 0 {
					tr = rs[0]
				}
				if fr == nil && len(rs) > 1 {
					fr = rs[1]
				}
			}
			if fr == nil || tr == nil {
				return exitcode.New(exitcode.NotFound, "NOT_ENOUGH_SCANS", "need two full scans to compare", "sudo vetctl scan")
			}
			d := ComputeDrift(fr, tr)
			if a.json {
				return a.writeJSON(d)
			}
			s := a.style(a.stdout)
			fmt.Fprintf(a.stderr, "Comparing %s with %s\n", fr.ID, tr.ID)
			if len(d.New)+len(d.Resolved)+len(d.State) == 0 {
				if ui.IsTerminal(a.stdout) {
					fmt.Fprintln(a.stdout, "No changes.")
				}
				return nil
			}
			for _, f := range d.New {
				fmt.Fprintf(a.stdout, "%s %s %s %s %s\n", s.Red("+"), s.Dim(f.ID), ui.Pad(f.Module, 8), s.Severity(f.Severity, 8), f.Title)
			}
			for _, f := range d.Resolved {
				fmt.Fprintf(a.stdout, "%s %s %s %s %s\n", s.Green("-"), s.Dim(f.ID), ui.Pad(f.Module, 8), s.Severity(f.Severity, 8), f.Title)
			}
			keys := make([]string, 0, len(d.State))
			for k := range d.State {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				sd := d.State[k]
				for _, x := range sd.Added {
					fmt.Fprintf(a.stdout, "%s %s %s\n", s.Yellow("+"), ui.Pad(k, 24), describe(x))
				}
				for _, x := range sd.Removed {
					fmt.Fprintf(a.stdout, "%s %s %s\n", s.Dim("-"), ui.Pad(k, 24), describe(x))
				}
			}
			return nil
		},
	}
	c.Flags().StringVar(&from, "from", "", "older scan ID (default: the previous full scan)")
	c.Flags().StringVar(&to, "to", "", "newer scan ID (default: the latest full scan)")
	return c
}

// describe renders a state item: strings as-is, objects as key=value pairs.
func describe(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		out := ""
		for i, k := range keys {
			if i > 0 {
				out += " "
			}
			out += fmt.Sprintf("%s=%v", k, m[k])
		}
		return out
	}
	return string(raw)
}
