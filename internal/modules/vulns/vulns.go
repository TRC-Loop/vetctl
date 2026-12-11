// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package vulns finds vulnerable packages and end-of-life software.
//
// OS packages are matched distro-aware: Debian, Ubuntu, Alpine and the RHEL
// family through their OSV.dev ecosystems (source packages and distro
// versions, so backported fixes are recognized), Arch through
// security.archlinux.org. Findings are grouped per source package and
// prioritized with CISA KEV, EPSS and runtime context: a vulnerable library
// loaded by a process listening on a public address ranks above one that
// is installed but never runs.
package vulns

import (
	"context"
	"fmt"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "vulns" }
func (*Module) Description() string { return "Vulnerable packages, app dependencies, EOL, Docker" }

// SupportsTargets: with targets, only matching packages and images are checked.
func (*Module) SupportsTargets() bool { return true }

// Run performs the checks.
func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	fc := feeds.For(env, r)
	defer fc.ReportTo(nil)
	p := newPrioritizer(ctx, env, fc, r)

	checkOSPackages(ctx, env, r, fc, p)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if env.Config.Vulns.AppDependencies {
		checkAppDependencies(ctx, env, r, fc, p)
	}
	if env.Config.Vulns.Docker && env.Opts.DockerDeep {
		checkImages(ctx, env, r, fc, p)
	}
	if env.Config.Vulns.EOL {
		checkEOL(ctx, env, r, fc)
	}
	for _, w := range fc.Warnings() {
		r.Warn("%s", w)
	}
	return ctx.Err()
}

// feedError wraps a feed failure with a hint.
func feedError(what string, err error) error {
	return fmt.Errorf("%s: %w (check network access, or run: vetctl feeds update)", what, err)
}
