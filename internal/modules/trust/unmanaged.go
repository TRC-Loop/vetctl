// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package trust

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// unmanaged lists regular executable files in dir that no package owns.
func unmanaged(env *scan.Env, owners *inventory.Owners, dir string) []string {
	entries, err := env.FS.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.Type().IsRegular() { // symlinks are usually alternatives
			continue
		}
		info, err := e.Info()
		if err != nil || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		p := path.Join(dir, e.Name())
		if _, ok := owners.Owner(p); ok {
			continue
		}
		out = append(out, p)
	}
	return out
}

func isLocal(dir string) bool { return strings.HasPrefix(dir, "/usr/local/") || dir == "/usr/local" }

func checkUnmanaged(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	owners, err := inventory.FileOwners(ctx, env)
	if err != nil {
		r.Debug("file ownership unavailable: %v", err)
		return
	}
	if owners == nil || !owners.Complete || owners.Len() == 0 {
		r.Debug("package file lists incomplete, skipping unmanaged binary check")
		return
	}
	var system, local []string
	for _, dir := range env.Config.Trust.BinaryDirs {
		dir = path.Clean(dir)
		files := unmanaged(env, owners, dir)
		if isLocal(dir) {
			local = append(local, files...)
		} else {
			system = append(system, files...)
		}
	}

	const perFileLimit = 20
	r.AddTotal(1)
	switch {
	case len(system) == 0:
		r.Pass("binaries.unmanaged", "every binary in system directories belongs to a package")
	case len(system) <= perFileLimit:
		r.AddTotal(len(system) - 1)
		for _, p := range system {
			r.Find(finding.Finding{
				Check:    "binaries.unmanaged",
				Subject:  p,
				Severity: finding.Medium,
				Title:    "binary not installed by the package manager: " + p,
				Detail: p + " is an executable in a system directory that no installed package owns. It gets " +
					"no security updates and may have been placed there by an installer script, or by an attacker.",
				Fix: &finding.Fix{
					Commands: []string{"ls -l " + p, "sha256sum " + p},
					Note:     "Find out where it came from. Move manually installed tools to /usr/local/bin.",
				},
			})
		}
	default:
		r.Find(finding.Finding{
			Check:    "binaries.unmanaged",
			Subject:  "system",
			Severity: finding.Medium,
			Title:    fmt.Sprintf("%d binaries in system directories not installed by the package manager", len(system)),
			Detail:   "Executables in system directories that no installed package owns get no security updates.",
			Evidence: map[string]any{"files": limitStrings(system, 200)},
		})
	}
	if len(local) > 0 {
		r.AddTotal(1)
		r.Find(finding.Finding{
			Check:    "binaries.local",
			Subject:  "/usr/local",
			Severity: finding.Low,
			Title:    fmt.Sprintf("%d manually installed binaries in /usr/local", len(local)),
			Detail: "These binaries were installed outside the package manager. That is what /usr/local is for, " +
				"but nobody updates them automatically: check them for updates regularly.",
			Evidence: map[string]any{"files": limitStrings(local, 200)},
		})
	}
}

func limitStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(in[:n:n], fmt.Sprintf("... %d more", len(in)-n))
}
