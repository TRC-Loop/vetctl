// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package logins analyses login activity since the last scan.
package logins

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "logins" }
func (*Module) Description() string { return "Failed bursts, root logins, new IPs and countries, odd hours" }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
