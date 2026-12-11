// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package trust checks software integrity and provenance: modified package
// files, third-party repositories and binaries the package manager does not
// know about.
package trust

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/rules"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string { return "trust" }
func (*Module) Description() string {
	return "Package integrity, third-party repos, unmanaged binaries"
}

func (m *Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	if err := rules.RunFor(ctx, env, r, m.Name()); err != nil {
		r.Error(err)
	}
	if env.Config.Trust.Integrity {
		checkIntegrity(ctx, env, r)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	checkRepos(ctx, env, r)
	checkUnmanaged(ctx, env, r)
	return ctx.Err()
}
