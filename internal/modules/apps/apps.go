// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package apps checks specific software in depth: Docker, nginx, Apache
// and Nginx Proxy Manager, on the host and inside containers.
package apps

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string          { return "apps" }
func (*Module) Description() string   { return "Docker, nginx, Apache and Nginx Proxy Manager in depth" }
func (*Module) SupportsTargets() bool { return true }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
