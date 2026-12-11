// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package trust checks software integrity and provenance.
package trust

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "trust" }
func (*Module) Description() string { return "Package integrity, third-party repos, unmanaged binaries" }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
