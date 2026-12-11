// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package watcher

import (
	"context"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

func TestLoginTracker(t *testing.T) {
	cfg := config.Default().Logins
	cfg.FailedBurst = 3
	cfg.OddHours = ""
	tr := newLoginTracker(cfg)
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	var got []finding.Finding
	for i := range 3 {
		got = append(got, tr.line("Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2", at.Add(time.Duration(i)*time.Second))...)
	}
	if len(got) != 1 || got[0].Check != "login.failed_burst" {
		t.Fatalf("burst: %+v", got)
	}
	got = tr.line("Accepted password for root from 203.0.113.9 port 4243 ssh2", at.Add(5*time.Second))
	checks := map[string]bool{}
	for _, f := range got {
		checks[f.Check] = true
	}
	if !checks["login.brute_force_success"] || !checks["login.root"] {
		t.Fatalf("accepted: %+v", got)
	}
	if fs := tr.line("Accepted publickey for alice from 198.51.100.1 port 1 ssh2", at); len(fs) != 0 {
		t.Errorf("normal login reported: %+v", fs)
	}
}

func TestOddHours(t *testing.T) {
	cfg := config.Default().Logins
	cfg.OddHours = "00:00-05:00"
	tr := newLoginTracker(cfg)
	at := time.Date(2026, 12, 11, 3, 0, 0, 0, time.Local)
	fs := tr.line("Accepted publickey for alice from 198.51.100.1 port 1 ssh2", at)
	if len(fs) != 1 || fs[0].Check != "login.odd_hours" {
		t.Fatalf("got %+v", fs)
	}
}

func TestParseJournalLine(t *testing.T) {
	msg, at := parseJournalLine([]byte(`{"MESSAGE":"Accepted publickey for a from 1.2.3.4 port 5 ssh2","__REALTIME_TIMESTAMP":"1765450000000000"}`))
	if msg == "" || at.Unix() != 1765450000 {
		t.Fatalf("got %q %v", msg, at)
	}
	msg, _ = parseJournalLine([]byte(`{"MESSAGE":[104,105]}`))
	if msg != "hi" {
		t.Fatalf("binary message %q", msg)
	}
}

func TestEmitCooldown(t *testing.T) {
	cfg := config.Default()
	sent := 0
	now := time.Now()
	w := New(Options{Config: cfg, Send: func(context.Context, finding.Finding) error { sent++; return nil }, Now: func() time.Time { return now }})
	f := finding.Finding{Check: "canary", Subject: "/x", Severity: finding.Critical, Title: "t"}
	w.Emit(context.Background(), f)
	w.Emit(context.Background(), f)
	now = now.Add(cfg.Watcher.Cooldown.Duration + time.Second)
	w.Emit(context.Background(), f)
	if sent != 2 {
		t.Fatalf("sent %d, want 2", sent)
	}
}
