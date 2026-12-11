// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import "github.com/spf13/cobra"

func newCanaryCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "canary", Short: "Create and list canary files", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("canary") }}
}
