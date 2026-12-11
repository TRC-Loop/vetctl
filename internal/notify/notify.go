// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package notify sends alerts to ntfy, email, Matrix and Pushover, and
// writes Prometheus textfile metrics.
package notify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
)

// Message is one notification, independent of the channel.
type Message struct {
	Title    string
	Body     string
	Severity finding.Severity // drives priority; None for informational messages
	Tags     []string
}

// HasTargets reports whether any notification channel is configured.
func HasTargets(cfg *config.Config) bool {
	n := cfg.Notify
	return len(n.Ntfy)+len(n.Email)+len(n.Matrix)+len(n.Pushover) > 0
}

// Scan sends notifications for a finished scan: only active findings at or
// above the threshold that are new since prev (deduplicated), grouped and
// formatted as configured. It returns nil when nothing needed sending.
func Scan(ctx context.Context, cfg *config.Config, rep, prev *report.Report, client *http.Client) error {
	if !HasTargets(cfg) || rep == nil {
		return nil
	}
	return sendAll(ctx, cfg, client, BuildScanMessages(cfg, rep, prev))
}

// Failure notifies that a scan failed (crash, feed unreachable).
func Failure(ctx context.Context, cfg *config.Config, hostname string, cause error, client *http.Client) error {
	if !HasTargets(cfg) || cause == nil {
		return nil
	}
	msg := Message{
		Title:    "vetctl scan failed on " + hostname,
		Body:     fmt.Sprintf("vetctl scan failed on %s: %v", hostname, cause),
		Severity: finding.High,
		Tags:     []string{"warning"},
	}
	return sendAll(ctx, cfg, client, []Message{msg})
}

// Event sends one real-time finding from the watcher.
func Event(ctx context.Context, cfg *config.Config, hostname string, f finding.Finding, client *http.Client) error {
	if !HasTargets(cfg) || f.Severity < cfg.Notify.Threshold {
		return nil
	}
	return sendAll(ctx, cfg, client, []Message{findingMessage(hostname, f)})
}

// BuildScanMessages turns a report into the messages to send. It is
// exported for tests and previews; an empty result means nothing to send.
func BuildScanMessages(cfg *config.Config, rep, prev *report.Report) []Message {
	n := cfg.Notify
	host := rep.Host.Hostname
	newIDs := map[string]bool{}
	for _, id := range rep.Changes.New {
		newIDs[id] = true
	}
	var selected []finding.Finding
	for _, f := range rep.Active() {
		if f.Severity < n.Threshold {
			continue
		}
		if prev != nil && !newIDs[f.ID] {
			continue
		}
		selected = append(selected, f)
	}
	finding.SortBySeverity(selected)

	var resolved []finding.Finding
	if n.OnResolved && prev != nil {
		gone := map[string]bool{}
		for _, id := range rep.Changes.Resolved {
			gone[id] = true
		}
		for _, f := range prev.Active() {
			if gone[f.ID] && f.Severity >= n.Threshold {
				resolved = append(resolved, f)
			}
		}
		finding.SortBySeverity(resolved)
	}
	if len(selected) == 0 && len(resolved) == 0 {
		return nil
	}

	if n.Grouping == "finding" {
		var out []Message
		for _, f := range selected {
			out = append(out, findingMessage(host, f))
		}
		if len(resolved) > 0 {
			var b strings.Builder
			for _, f := range resolved {
				fmt.Fprintf(&b, "%s\n", line(f))
			}
			out = append(out, Message{
				Title: fmt.Sprintf("vetctl: %d resolved on %s", len(resolved), host),
				Body:  strings.TrimRight(b.String(), "\n"),
				Tags:  []string{"white_check_mark"},
			})
		}
		return out
	}

	msg := Message{Tags: []string{"vetctl"}}
	if len(selected) > 0 {
		msg.Severity = selected[0].Severity
		msg.Title = fmt.Sprintf("vetctl: %d new %s on %s", len(selected), plural(len(selected), "finding", "findings"), host)
		msg.Tags = append(msg.Tags, tagFor(msg.Severity))
	} else {
		msg.Title = fmt.Sprintf("vetctl: %d resolved on %s", len(resolved), host)
		msg.Tags = append(msg.Tags, "white_check_mark")
	}
	var sections []string
	content := n.Content
	if len(content) == 0 {
		content = []string{"hostname", "counts", "changes", "top"}
	}
	if slices.Contains(content, "hostname") {
		h := "Host: " + host
		if pretty := rep.Host.OS.PrettyName; pretty != "" {
			h += " (" + pretty + ")"
		}
		sections = append(sections, h)
	}
	if slices.Contains(content, "counts") {
		s := rep.Summary
		sections = append(sections, fmt.Sprintf("Open: %d critical, %d high, %d medium, %d low (%d passed)",
			s.Critical, s.High, s.Medium, s.Low, s.Passed))
	}
	if slices.Contains(content, "changes") {
		if prev == nil {
			sections = append(sections, "First scan: no previous scan to compare with")
		} else {
			sections = append(sections, fmt.Sprintf("Changes: %d new, %d resolved since last scan",
				len(rep.Changes.New), len(rep.Changes.Resolved)))
		}
	}
	if slices.Contains(content, "top") && len(selected) > 0 {
		top := TopFindings(selected, n.TopOthers)
		var b strings.Builder
		b.WriteString("New findings:\n")
		for _, f := range top {
			b.WriteString("  " + line(f) + "\n")
		}
		if rest := len(selected) - len(top); rest > 0 {
			fmt.Fprintf(&b, "  ... and %d more (vetctl status)\n", rest)
		}
		sections = append(sections, strings.TrimRight(b.String(), "\n"))
	}
	if len(resolved) > 0 {
		var b strings.Builder
		b.WriteString("Resolved:\n")
		for _, f := range resolved {
			b.WriteString("  " + line(f) + "\n")
		}
		sections = append(sections, strings.TrimRight(b.String(), "\n"))
	}
	sections = append(sections, "Details: vetctl show <id>")
	msg.Body = strings.Join(sections, "\n\n")
	return []Message{msg}
}

// TopFindings returns all criticals plus up to others non-critical
// findings. fs must be sorted by severity.
func TopFindings(fs []finding.Finding, others int) []finding.Finding {
	var out []finding.Finding
	n := 0
	for _, f := range fs {
		if f.Severity == finding.Critical {
			out = append(out, f)
			continue
		}
		if n < others {
			out = append(out, f)
			n++
		}
	}
	return out
}

func line(f finding.Finding) string {
	return fmt.Sprintf("%s %s %s (%s)", f.Severity.Upper(), f.Module, f.Title, f.ID)
}

func findingMessage(host string, f finding.Finding) Message {
	var b strings.Builder
	fmt.Fprintf(&b, "Host: %s\n%s\n", host, line(f))
	if f.Detail != "" {
		b.WriteString("\n" + f.Detail + "\n")
	}
	fmt.Fprintf(&b, "\nDetails and fix: vetctl show %s", f.ID)
	return Message{
		Title:    fmt.Sprintf("%s %s: %s", f.Severity.Upper(), host, f.Title),
		Body:     b.String(),
		Severity: f.Severity,
		Tags:     []string{"vetctl", tagFor(f.Severity)},
	}
}

func tagFor(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "rotating_light"
	case finding.High:
		return "warning"
	}
	return "information_source"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// sendAll delivers every message to every configured target.
func sendAll(ctx context.Context, cfg *config.Config, client *http.Client, msgs []Message) error {
	if len(msgs) == 0 {
		return nil
	}
	if client == nil {
		client = http.DefaultClient
	}
	var errs []error
	for _, m := range msgs {
		for _, t := range cfg.Notify.Ntfy {
			if err := sendNtfy(ctx, client, t, m); err != nil {
				errs = append(errs, fmt.Errorf("ntfy %s: %w", t.Topic, err))
			}
		}
		for _, t := range cfg.Notify.Email {
			if err := sendEmail(ctx, t, m); err != nil {
				errs = append(errs, fmt.Errorf("email %s: %w", t.Host, err))
			}
		}
		for _, t := range cfg.Notify.Matrix {
			if err := sendMatrix(ctx, client, t, m); err != nil {
				errs = append(errs, fmt.Errorf("matrix %s: %w", t.RoomID, err))
			}
		}
		for _, t := range cfg.Notify.Pushover {
			if err := sendPushover(ctx, client, t, m); err != nil {
				errs = append(errs, fmt.Errorf("pushover: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}
