// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"context"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// checkVulns looks up every item with an OSV ecosystem and records the
// vulnerability IDs (CVE IDs where known).
func checkVulns(ctx context.Context, env *scan.Env, inv *Inventory) error {
	var pkgs []feeds.Package
	var idx []int
	for i, it := range inv.Items {
		if it.Ecosystem == "" || it.Version == "" {
			continue
		}
		name := it.Name
		// Debian and Ubuntu advisories are keyed by source package.
		if it.srcName != "" && (strings.HasPrefix(it.Ecosystem, "Debian") || strings.HasPrefix(it.Ecosystem, "Ubuntu")) {
			name = it.srcName
		}
		pkgs = append(pkgs, feeds.Package{Ecosystem: it.Ecosystem, Name: name, Version: it.Version})
		idx = append(idx, i)
	}
	if len(pkgs) == 0 {
		return nil
	}
	res, err := feeds.Shared(env).OSV(ctx, pkgs)
	if err != nil {
		return err
	}
	for qi, vulns := range res {
		if qi < 0 || qi >= len(idx) {
			continue
		}
		it := &inv.Items[idx[qi]]
		seen := map[string]bool{}
		for _, v := range vulns {
			ids := v.CVEs()
			if len(ids) == 0 {
				ids = []string{v.ID}
			}
			for _, id := range ids {
				if !seen[id] {
					seen[id] = true
					it.Vulns = append(it.Vulns, id)
				}
			}
		}
	}
	return nil
}
