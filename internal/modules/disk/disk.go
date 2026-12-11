// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package disk checks disk and storage health.
package disk

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "disk" }
func (*Module) Description() string { return "S.M.A.R.T., RAID, ZFS/btrfs, filesystem fill" }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	return scan.Skip("not implemented yet")
}
