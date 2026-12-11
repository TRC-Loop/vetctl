// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package hardening implements the "config" module: configuration and
// hardening checks. Simple checks (sshd, sysctl, file modes) are TOML rules
// from internal/rules; the checks here need real logic.
package hardening

import (
	"context"

	"github.com/TRC-Loop/vetctl/internal/rules"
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

func (m *Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	if _, err := rules.SSHD(ctx, env); err == nil {
		r.Info("sshd -T parsed")
	} else if err != rules.ErrNoSSHD {
		r.Warn("%v", err)
	}
	if err := rules.RunFor(ctx, env, r, m.Name()); err != nil {
		r.Error(err)
	}
	checks := []func(context.Context, *scan.Env, *scan.Reporter){
		checkMAC,
		checkFirewall,
		checkSudoers,
		checkShadow,
		checkUID0,
		checkUnusedAccounts,
		checkAutoUpdates,
		checkTimeSync,
		checkSensitivePaths,
	}
	for _, c := range checks {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c(ctx, env, r)
	}
	return nil
}
