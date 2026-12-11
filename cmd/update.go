// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import "github.com/spf13/cobra"

func newUpdateCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "update", Short: "Update vetctl to the latest signed release", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("update") }}
}
