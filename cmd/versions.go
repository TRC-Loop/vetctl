// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import "github.com/spf13/cobra"

func newVersionsCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "versions", Short: "Export versions of all installed software", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("versions") }}
}
