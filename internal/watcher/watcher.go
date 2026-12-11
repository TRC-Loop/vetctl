// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package watcher is the optional always-on process behind `vetctl watch`.
// It reacts in real time to canary file access, risky logins and drift in
// SUID binaries, authorized_keys and cron, and sends notifications. All
// other checks stay in the scheduled scan.
package watcher

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/notify"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Module is the module name used for watcher findings.
const Module = "watch"

// Options configure a Watcher.
type Options struct {
	Config   *config.Config
	Hostname string
	HTTP     *http.Client
	FS       sysx.FS
	Run      sysx.Runner
	// Log receives every event for the live log; may be nil.
	Log func(scan.Event)
	// Send delivers a finding; defaults to notify.Event.
	Send func(ctx context.Context, f finding.Finding) error
	Now  func() time.Time
}

// Watcher watches files and logins until its context is cancelled.
type Watcher struct {
	o    Options
	mu   sync.Mutex
	last map[string]time.Time
}

// New creates a watcher.
func New(o Options) *Watcher {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.FS.Root == "" {
		o.FS.Root = "/"
	}
	if o.Send == nil {
		o.Send = func(ctx context.Context, f finding.Finding) error {
			return notify.Event(ctx, o.Config, o.Hostname, f, o.HTTP)
		}
	}
	return &Watcher{o: o, last: map[string]time.Time{}}
}

func (w *Watcher) log(level scan.Level, format string, args ...any) {
	if w.o.Log != nil {
		w.o.Log(scan.Event{Time: w.o.Now(), Level: level, Module: Module, Message: fmt.Sprintf(format, args...)})
	}
}

// Emit logs a finding and sends it, unless the same finding was sent within
// the cooldown (watcher.cooldown).
func (w *Watcher) Emit(ctx context.Context, f finding.Finding) {
	f.Module = Module
	f.EnsureID()
	now := w.o.Now()
	w.mu.Lock()
	last, seen := w.last[f.ID]
	cool := w.o.Config.Watcher.Cooldown.Duration
	suppressed := seen && now.Sub(last) < cool
	if !suppressed {
		w.last[f.ID] = now
	}
	w.mu.Unlock()
	if w.o.Log != nil {
		w.o.Log(scan.Event{Time: now, Level: scan.Found, Module: Module, Message: f.Title, Finding: &f})
	}
	if suppressed {
		return
	}
	if err := w.o.Send(ctx, f); err != nil {
		w.log(scan.Error, "notification failed: %v", err)
	}
}

// Run starts the enabled watchers and blocks until ctx is cancelled. It
// fails only when nothing at all could be watched.
func (w *Watcher) Run(ctx context.Context) error {
	cfg := w.o.Config.Watcher
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	started := 0
	if cfg.Canaries || cfg.Drift {
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := w.watchFiles(ctx); err != nil && ctx.Err() == nil {
				errs <- fmt.Errorf("file watcher: %w", err)
			}
		}()
	}
	if cfg.Logins {
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := w.followLogins(ctx); err != nil && ctx.Err() == nil {
				errs <- fmt.Errorf("login watcher: %w", err)
			}
		}()
	}
	if started == 0 {
		return errors.New("everything is disabled in [watcher]: enable canaries, logins or drift")
	}
	failed := 0
	var all []error
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		select {
		case err := <-errs:
			failed++
			all = append(all, err)
			w.log(scan.Error, "%v", err)
			if failed == started {
				return errors.Join(all...)
			}
		case <-done:
			return nil
		}
	}
}
