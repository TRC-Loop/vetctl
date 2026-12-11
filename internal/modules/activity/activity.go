// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package activity detects suspicious behaviour and drift: new users, SUID
// binaries, cron jobs, systemd units, SSH keys and ports since the last
// scan, processes running from temporary directories, touched canary files,
// connections to blocklisted IPs and crypto miners.
package activity

import (
	"context"
	"fmt"

	"github.com/TRC-Loop/vetctl/internal/procfs"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string { return "activity" }
func (*Module) Description() string {
	return "Drift, processes in temp dirs, canaries, blocklists, miners"
}

// Run performs the checks.
func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	d := &drift{env: env, r: r}
	d.users()
	d.suid(ctx)
	d.cron()
	d.units(ctx)
	d.keys()

	snap, err := procfs.Shared(ctx, env)
	if err != nil {
		r.Error(fmt.Errorf("read processes: %w", err))
	} else {
		d.ports(snap)
		checkProcesses(ctx, env, r, snap)
		checkMiners(ctx, env, r, snap)
		if env.Config.Behaviour.BlocklistOutbound {
			checkBlocklist(ctx, env, r, snap)
		}
	}
	if env.Config.Behaviour.Canaries {
		checkCanaries(env, r)
	}
	if len(d.learned) > 0 {
		r.Info("first scan for %s: baseline recorded, changes are reported from the next scan", joinAnd(d.learned))
	}
	return ctx.Err()
}

func joinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	out := ""
	for i, s := range items {
		switch {
		case i == 0:
			out = s
		case i == len(items)-1:
			out += " and " + s
		default:
			out += ", " + s
		}
	}
	return out
}
