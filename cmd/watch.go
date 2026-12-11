// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import "github.com/spf13/cobra"

func newWatchCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "watch", Short: "Run the always-on watcher", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("watch") }}
}
