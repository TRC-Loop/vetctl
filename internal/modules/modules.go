// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package modules lists all scan modules in run order.
package modules

import (
	"github.com/TRC-Loop/vetctl/internal/modules/activity"
	"github.com/TRC-Loop/vetctl/internal/modules/apps"
	"github.com/TRC-Loop/vetctl/internal/modules/disk"
	"github.com/TRC-Loop/vetctl/internal/modules/hardening"
	"github.com/TRC-Loop/vetctl/internal/modules/logins"
	"github.com/TRC-Loop/vetctl/internal/modules/ops"
	"github.com/TRC-Loop/vetctl/internal/modules/secrets"
	"github.com/TRC-Loop/vetctl/internal/modules/surface"
	"github.com/TRC-Loop/vetctl/internal/modules/trust"
	"github.com/TRC-Loop/vetctl/internal/modules/vulns"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// All returns every module in run order.
func All() []scan.Module {
	return []scan.Module{
		vulns.New(),
		hardening.New(),
		apps.New(),
		surface.New(),
		logins.New(),
		secrets.New(),
		trust.New(),
		activity.New(),
		disk.New(),
		ops.New(),
	}
}

// Names returns the module names in run order.
func Names() []string {
	var out []string
	for _, m := range All() {
		out = append(out, m.Name())
	}
	return out
}
