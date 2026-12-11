// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package surface checks the network attack surface.
package surface

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "surface" }
func (*Module) Description() string { return "Open ports, Docker firewall bypass, TLS" }

// SupportsTargets: with targets, only sockets of matching processes and containers are checked.
func (*Module) SupportsTargets() bool { return true }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
