// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/buildinfo"
	"github.com/TRC-Loop/vetctl/internal/modules"
	"github.com/TRC-Loop/vetctl/internal/report"
)

func newVersionCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Example: `  vetctl version
  vetctl version --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.json {
				return a.writeJSON(map[string]any{
					"version":       buildinfo.Version,
					"commit":        buildinfo.Commit,
					"date":          buildinfo.Date,
					"go":            runtime.Version(),
					"platform":      platform(),
					"report_schema": report.Schema,
					"modules":       modules.Names(),
				})
			}
			fmt.Fprintln(a.stdout, buildinfo.String())
			return nil
		},
	}
}
