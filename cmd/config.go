// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/packaging"
)

func newConfigCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "config",
		Short: "Create or check the config file",
		Long: `vetctl runs without a config file. "vetctl config init" writes one with
every option set to its default value and explained, so you only change
what you need.`,
		Example: `  sudo vetctl config init
  vetctl config init --print > my-config.toml
  vetctl config check`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	c.AddCommand(newConfigInitCmd(a), newConfigCheckCmd(a))
	for _, sub := range c.Commands() {
		addDocsFooter(sub)
	}
	return c
}

// exampleConfig is the example config without its SPDX header.
func exampleConfig() []byte {
	b := packaging.ExampleConfig
	for bytes.HasPrefix(b, []byte("# SPDX-")) {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		} else {
			break
		}
	}
	return bytes.TrimLeft(b, "\n")
}

func newConfigInitCmd(a *app) *cobra.Command {
	var overwrite, print bool
	c := &cobra.Command{
		Use:   "init",
		Short: "Write a config file with every option explained",
		Long: `Write the config file (default ` + config.DefaultPath + `, or the path from
--config) with every option set to its default and explained. Optional
blocks (notification channels, backups) are commented out. An existing file
is left alone
unless --overwrite is given.`,
		Example: `  sudo vetctl config init
  sudo vetctl config init --overwrite
  vetctl config init --print | less`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			data := exampleConfig()
			if print {
				_, err := a.stdout.Write(data)
				return err
			}
			path := orDefault(a.configPath, config.DefaultPath)
			if _, err := os.Stat(path); err == nil && !overwrite {
				return exitcode.New(exitcode.Usage, "CONFIG_EXISTS",
					path+" already exists; nothing was changed",
					"vetctl config init --overwrite (replaces it), or edit it: sudoedit "+path)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return writeErr(path, err)
			}
			if err := report.AtomicWrite(path, data, 0o644); err != nil {
				return writeErr(path, err)
			}
			if !a.quiet {
				fmt.Fprintf(a.stdout, "wrote %s\n", path)
				fmt.Fprintln(a.stderr, a.style(a.stderr).Dim("Every option is set to its default and explained. Change what you need,\nthen run: vetctl config check"))
			}
			return nil
		},
	}
	c.Flags().BoolVar(&overwrite, "overwrite", false, "replace an existing config file")
	c.Flags().BoolVar(&print, "print", false, "print the example config to stdout instead of writing it")
	return c
}

func writeErr(path string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return exitcode.Wrap(exitcode.Permission, "PERMISSION", err, "sudo vetctl config init")
	}
	return exitcode.Wrap(exitcode.Runtime, "WRITE_FAILED", err, "")
}

func newConfigCheckCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Check the config file for mistakes",
		Example: `  vetctl config check
  vetctl config check -c ./test.toml`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := orDefault(a.configPath, config.DefaultPath)
			_, statErr := os.Stat(path)
			if _, err := a.config(); err != nil {
				return err
			}
			if a.json {
				return a.writeJSON(map[string]any{"path": path, "exists": statErr == nil, "valid": true})
			}
			if statErr != nil {
				fmt.Fprintf(a.stdout, "no config file at %s; using the defaults\n", path)
				fmt.Fprintln(a.stderr, a.style(a.stderr).Dim("Create one with: sudo vetctl config init"))
				return nil
			}
			fmt.Fprintf(a.stdout, "%s is valid\n", path)
			return nil
		},
	}
}
