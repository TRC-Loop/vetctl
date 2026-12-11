// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package vulns finds vulnerable packages and end-of-life software.
package vulns

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "vulns" }
func (*Module) Description() string { return "Vulnerable packages, app dependencies, EOL, Docker" }

// SupportsTargets: with targets, only matching packages and images are checked.
func (*Module) SupportsTargets() bool { return true }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
