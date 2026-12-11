// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package hardening

import (
	"context"
	"fmt"
	"path"
	"slices"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/rules"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// checkSensitivePaths flags world-writable files and directories from
// hardening.sensitive_paths. Paths with their own file_mode rule are left
// to the rule, so a file is not reported twice.
func checkSensitivePaths(_ context.Context, env *scan.Env, r *scan.Reporter) {
	var covered []string
	if set, err := rules.Shared(env); err == nil {
		covered = set.CoveredPaths()
	}
	for _, p := range env.Config.Hardening.SensitivePaths {
		p = path.Clean(p)
		if slices.Contains(covered, p) {
			continue
		}
		st, err := env.FS.Lstat(p)
		if err != nil {
			continue
		}
		r.AddTotal(1)
		check := "perm.sensitive"
		if st.Mode().Perm()&0o002 == 0 {
			r.Pass(check, p+" is not world-writable")
			continue
		}
		kind := "file"
		if st.IsDir() {
			kind = "directory"
		}
		r.Find(finding.Finding{
			Check:    check,
			Subject:  p,
			Severity: finding.High,
			Title:    fmt.Sprintf("%s is world-writable (mode %04o)", p, st.Mode().Perm()),
			Detail:   fmt.Sprintf("Every local user can change the %s %s, which is listed as sensitive in hardening.sensitive_paths.", kind, p),
			Fix:      &finding.Fix{Commands: []string{"chmod o-w " + p}},
		})
	}
}
