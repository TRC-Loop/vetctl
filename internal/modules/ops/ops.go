// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package ops checks operational health: backup freshness, pending reboots
// and processes still using deleted libraries after an update.
package ops

import (
	"context"
	"time"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "ops" }
func (*Module) Description() string { return "Backup freshness, pending reboot, stale libraries" }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	checkBackups(ctx, env, r)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	checkReboot(ctx, env, r)
	checkStaleLibs(env, r)
	return ctx.Err()
}

func now(env *scan.Env) time.Time {
	if env.Now != nil {
		return env.Now()
	}
	return time.Now()
}
