// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package activity detects suspicious behaviour and drift.
package activity

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "activity" }
func (*Module) Description() string { return "Drift, processes in temp dirs, canaries, blocklists, miners" }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
