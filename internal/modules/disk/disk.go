// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package disk checks disk and storage health: S.M.A.R.T., mdadm, ZFS,
// btrfs and filesystem fill levels.
package disk

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/fswalk"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "disk" }
func (*Module) Description() string { return "S.M.A.R.T., RAID, ZFS/btrfs, filesystem fill" }

func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	mounts, err := fswalk.ReadMounts(env.FS)
	if err != nil {
		r.Error(err)
	}
	if env.Config.Disk.SMART {
		checkSMART(ctx, env, r)
	}
	checkMdstat(env, r)
	checkZFS(ctx, env, r)
	checkBtrfs(ctx, env, r, mounts)
	checkFill(env, r, mounts)
	return ctx.Err()
}
