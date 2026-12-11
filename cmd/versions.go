// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TRC-Loop/vetctl/internal/exitcode"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/scanrun"
	"github.com/TRC-Loop/vetctl/internal/versions"
)

func newVersionsCmd(a *app) *cobra.Command {
	var (
		format                                  string
		file                                    string
		dockerDeep, deep                        bool
		check, updates, vulns, refresh, offline bool
	)
	c := &cobra.Command{
		Use:   "versions [software...]",
		Short: "Export versions of all installed software",
		Long: `Export the versions of everything installed: OS packages, application
dependencies from lock files, and Docker images with their tags. With
--docker-deep (or --deep) the packages inside every image are included.

Formats: json (default), csv, cyclonedx (CycloneDX 1.6) and spdx (SPDX 2.3).

--updates adds available updates: OS packages from the package index
(versions.index_mode decides whether the system index, a private copy or a
refreshed index is used) and Docker images by comparing the tag's digest in
the registry. --vulns adds known vulnerabilities from OSV.dev. --check does
both. Without these flags nothing leaves the machine.

With software names only matching packages and images are exported.`,
		Example: `  vetctl versions > inventory.json
  vetctl versions -o cyclonedx -f sbom.cdx.json --deep
  vetctl versions --check -o csv | grep -v ',,$'
  vetctl versions nginx --updates`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.config()
			if err != nil {
				return err
			}
			if a.json {
				format = "json"
			}
			if !slices.Contains(versions.Formats, format) {
				return exitcode.New(exitcode.Usage, "USAGE",
					fmt.Sprintf("unknown format %q (want %s)", format, strings.Join(versions.Formats, ", ")), "vetctl versions --help")
			}
			if check {
				updates, vulns = true, true
			}
			if refresh && cfg.Versions.IndexMode != "flag" {
				fmt.Fprintf(a.stderr, "Note: --refresh only applies with versions.index_mode = \"flag\" (current: %s)\n", cfg.Versions.IndexMode)
			}
			for i, t := range args {
				args[i] = scan.NormalizeTarget(t)
			}
			opts := scan.Options{DockerDeep: dockerDeep || deep, Offline: offline || cfg.Feeds.Offline, Targets: args}
			env := versions.NewEnv(cmd.Context(), cfg, opts, scanrun.HTTPClient(cfg))
			if a.verbose {
				fmt.Fprintln(a.stderr, "Collecting inventory...")
			}
			inv, err := versions.Collect(cmd.Context(), env, versions.Options{
				DockerDeep: opts.DockerDeep, Updates: updates, Vulns: vulns, Refresh: refresh, Offline: opts.Offline,
			})
			if err != nil {
				return err
			}
			if len(args) > 0 {
				var keep []versions.Item
				for _, it := range inv.Items {
					if opts.MatchesTarget(it.Name) || (it.Source != "" && opts.MatchesTarget(it.Source)) {
						keep = append(keep, it)
					}
				}
				if keep == nil {
					keep = []versions.Item{}
				}
				inv.Items = keep
			}
			if !a.quiet {
				for _, w := range inv.Warnings {
					fmt.Fprintln(a.stderr, a.style(a.stderr).Yellow("Warning:")+" "+w)
				}
			}
			if file == "" || file == "-" {
				return versions.Write(a.stdout, inv, format)
			}
			var buf bytes.Buffer
			if err := versions.Write(&buf, inv, format); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				return err
			}
			if err := report.AtomicWrite(file, buf.Bytes(), 0o644); err != nil {
				return exitcode.Wrap(exitcode.Permission, "WRITE_FAILED", err, "")
			}
			fmt.Fprintf(a.stderr, "%d items written to %s\n", len(inv.Items), file)
			return nil
		},
	}
	f := c.Flags()
	f.StringVarP(&format, "output", "o", "json", "format: "+strings.Join(versions.Formats, ", "))
	f.StringVarP(&file, "file", "f", "", "write to this file instead of stdout (atomic)")
	f.BoolVar(&dockerDeep, "docker-deep", false, "include packages inside every Docker image")
	f.BoolVar(&deep, "deep", false, "enable all deep options (--docker-deep)")
	f.BoolVar(&check, "check", false, "add available updates and known vulnerabilities")
	f.BoolVar(&updates, "updates", false, "add available updates only")
	f.BoolVar(&vulns, "vulns", false, "add known vulnerabilities only")
	f.BoolVar(&refresh, "refresh", false, "refresh the package index first (index_mode = flag)")
	f.BoolVar(&offline, "offline", false, "do not use the network")
	_ = c.RegisterFlagCompletionFunc("output", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return versions.Formats, cobra.ShellCompDirectiveNoFileComp
	})
	return c
}
