// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/buildinfo"
	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/scanrun"
	"github.com/TRC-Loop/vetctl/internal/selfupdate"
)

func newUpdateCmd(a *app) *cobra.Command {
	var preview, yes bool
	c := &cobra.Command{
		Use:   "update",
		Short: "Update vetctl to the latest signed release",
		Long: `Download the latest release for this platform, verify its minisign
signature with the release key (update.public_key, or the key built into
release binaries) and replace the running binary. The previous binary is
kept next to it as vetctl.old. Nothing is installed if verification fails.

At a terminal you are asked to confirm; elsewhere pass --yes.`,
		Example: `  sudo vetctl update --preview     # show what would change
  sudo vetctl update               # confirm interactively
  sudo vetctl update --yes         # unattended`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			pk, err := selfupdate.Key(cfg.Update.PublicKey)
			if errors.Is(err, selfupdate.ErrNoKey) {
				return exitcode.Wrap(exitcode.Usage, "NO_SIGNING_KEY", err,
					"set update.public_key in "+orDefault(cfg.Path, "/etc/vetctl/config.toml")+" to the key from the release page")
			}
			if err != nil {
				return exitcode.Wrap(exitcode.Usage, "BAD_SIGNING_KEY", err, "check update.public_key")
			}
			asset := selfupdate.CurrentAsset()
			fmt.Fprintf(a.stderr, "Checking %s/%s\n", cfg.Update.URL, asset)
			rel, err := selfupdate.Fetch(cmd.Context(), scanrun.HTTPClient(cfg), cfg.Update.URL, asset, pk)
			if err != nil {
				return exitcode.Wrap(exitcode.Runtime, "UPDATE_FAILED", err, "")
			}
			cur := buildinfo.Version
			newer := cur == "dev" || selfupdate.Compare(rel.Version, cur) > 0
			if a.json && preview {
				return a.writeJSON(map[string]any{"current": cur, "latest": rel.Version, "update": newer})
			}
			if !newer {
				fmt.Fprintf(a.stdout, "vetctl %s is up to date\n", cur)
				return nil
			}
			fmt.Fprintf(a.stdout, "vetctl %s -> %s (signature verified: %s)\n", cur, rel.Version, rel.TrustedComment)
			if preview {
				return nil
			}
			if !yes {
				if !a.interactive() {
					return exitcode.New(exitcode.Usage, "CONFIRM_REQUIRED", "refusing to replace the binary without confirmation",
						"sudo vetctl update --yes")
				}
				fmt.Fprint(a.stderr, "Install? [y/N] ")
				line, _ := bufio.NewReader(a.stdin).ReadString('\n')
				if ans := strings.ToLower(strings.TrimSpace(line)); ans != "y" && ans != "yes" {
					fmt.Fprintln(a.stderr, "Aborted.")
					return nil
				}
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if err := selfupdate.Install(exe, rel.Binary); err != nil {
				if errors.Is(err, os.ErrPermission) {
					return exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl update")
				}
				return err
			}
			fmt.Fprintf(a.stdout, "updated %s to %s\n", exe, rel.Version)
			return nil
		},
	}
	c.Flags().BoolVarP(&preview, "preview", "n", false, "show the version change without installing")
	c.Flags().BoolVarP(&yes, "yes", "y", false, "install without asking")
	return c
}
