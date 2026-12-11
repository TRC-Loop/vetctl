// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
)

func notYet(name string) error {
	return exitcode.New(exitcode.Runtime, "NOT_IMPLEMENTED", name+" is not implemented yet", "")
}

func newWatchCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "watch", Short: "Run the always-on watcher", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("watch") }}
}

func newFeedsCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "feeds", Short: "Update or inspect vulnerability and threat feeds", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("feeds") }}
}

func newCanaryCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "canary", Short: "Create and list canary files", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("canary") }}
}

func newVersionsCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "versions", Short: "Export versions of all installed software", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("versions") }}
}

func newUpdateCmd(a *app) *cobra.Command {
	return &cobra.Command{Use: "update", Short: "Update vetctl to the latest signed release", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return notYet("update") }}
}
