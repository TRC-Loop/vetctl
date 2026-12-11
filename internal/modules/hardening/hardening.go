// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package hardening implements the "config" module: configuration and hardening checks.
package hardening

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string { return "config" }
func (*Module) Description() string {
	return "SSH, sysctl, MAC, firewall, sudo, accounts, updates, NTP, permissions"
}

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
