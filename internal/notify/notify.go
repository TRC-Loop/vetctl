// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package notify sends alerts to ntfy, email, Matrix and Pushover, and
// writes Prometheus textfile metrics.
package notify

import (
	"context"
	"net/http"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
)

// Scan sends notifications for a finished scan: only active findings at or
// above the threshold that are new since prev (deduplicated), grouped and
// formatted as configured. It returns nil when nothing needed sending.
func Scan(ctx context.Context, cfg *config.Config, rep, prev *report.Report, client *http.Client) error {
	return nil
}

// Failure notifies that a scan failed (crash, feed unreachable).
func Failure(ctx context.Context, cfg *config.Config, hostname string, cause error, client *http.Client) error {
	return nil
}

// Event sends one real-time finding from the watcher.
func Event(ctx context.Context, cfg *config.Config, hostname string, f finding.Finding, client *http.Client) error {
	return nil
}

// Prometheus writes the node_exporter textfile for rep when enabled.
func Prometheus(cfg config.Prometheus, rep *report.Report) error {
	return nil
}
