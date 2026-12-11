// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import "github.com/spf13/cobra"

func newFeedsCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "feeds", Short: "Update or inspect vulnerability and threat feeds", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("feeds") }}
}
