// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// checkOSUpdates fills Item.Update for host OS packages.
//
// Index modes (versions.index_mode):
//   - flag: use the system package index; refresh it only with --refresh
//   - own: keep a private copy of the index under the cache dir (apt, dnf);
//     the system index is never touched
//   - system: use the system index as it is and warn when it is stale
func checkOSUpdates(ctx context.Context, env *scan.Env, inv *Inventory, opts Options, warn func(string, ...any)) error {
	mode := env.Config.Versions.IndexMode
	cache := filepath.Join(env.Config.General.CacheDir, "index")
	var updates map[string]string
	var err error
	switch env.Host.OS.Family {
	case host.FamilyDebian:
		updates, err = aptUpdates(ctx, env, mode, opts, cache, warn)
	case host.FamilyRHEL:
		updates, err = dnfUpdates(ctx, env, mode, opts, cache, warn)
	case host.FamilyAlpine:
		updates, err = apkUpdates(ctx, env, mode, opts, warn)
	case host.FamilyArch:
		updates, err = pacmanUpdates(ctx, env, mode, warn)
	default:
		return fmt.Errorf("update checks are not supported on %q", env.Host.OS.ID)
	}
	if err != nil {
		return err
	}
	for i := range inv.Items {
		if inv.Items[i].Kind != KindOS {
			continue
		}
		if v, ok := updates[inv.Items[i].Name]; ok {
			inv.Items[i].Update = v
		}
	}
	return nil
}

func run(ctx context.Context, r sysx.Runner, name string, args ...string) (string, error) {
	res, err := r.Run(ctx, name, args...)
	if err != nil {
		return "", err
	}
	return string(res.Stdout), nil
}

func staleWarn(env *scan.Env, path string, warn func(string, ...any)) {
	st, err := env.FS.Stat(path)
	if err != nil {
		return
	}
	limit := env.Config.Versions.StaleAfter.Duration
	if limit > 0 && time.Since(st.ModTime()) > limit {
		warn("package index %s is %s old; results may miss updates (run with --refresh or set versions.index_mode = \"own\")",
			path, time.Since(st.ModTime()).Round(time.Hour))
	}
}

func aptUpdates(ctx context.Context, env *scan.Env, mode string, opts Options, cache string, warn func(string, ...any)) (map[string]string, error) {
	var aptOpts []string
	switch mode {
	case "own":
		lists := filepath.Join(cache, "apt-lists")
		apc := filepath.Join(cache, "apt-cache")
		for _, d := range []string{filepath.Join(lists, "partial"), filepath.Join(apc, "archives", "partial")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return nil, err
			}
		}
		aptOpts = []string{"-o", "Dir::State::Lists=" + lists, "-o", "Dir::Cache=" + apc}
		if !opts.Offline {
			res, err := env.Run.Run(ctx, "apt-get", append(aptOpts, "-qq", "update")...)
			if err != nil {
				return nil, err
			}
			if res.ExitCode != 0 {
				warn("apt-get update (private index): %s", strings.TrimSpace(string(res.Stderr)))
			}
		}
	case "flag":
		if opts.Refresh && !opts.Offline {
			res, err := env.Run.Run(ctx, "apt-get", "-qq", "update")
			if err != nil {
				return nil, err
			}
			if res.ExitCode != 0 {
				return nil, fmt.Errorf("apt-get update failed: %s", strings.TrimSpace(string(res.Stderr)))
			}
		} else {
			staleWarn(env, "/var/lib/apt/lists", warn)
		}
	default:
		staleWarn(env, "/var/lib/apt/lists", warn)
	}
	out, err := run(ctx, env.Run, "apt", append(aptOpts, "list", "--upgradable")...)
	if err != nil {
		return nil, err
	}
	return ParseAptUpgradable(out), nil
}

// ParseAptUpgradable parses `apt list --upgradable`:
//
//	openssl/jammy-updates 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]
func ParseAptUpgradable(out string) map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, "[upgradable from:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name, _, _ := strings.Cut(f[0], "/")
		m[name] = f[1]
	}
	return m
}

func dnfUpdates(ctx context.Context, env *scan.Env, mode string, opts Options, cache string, warn func(string, ...any)) (map[string]string, error) {
	tool := "dnf"
	if _, ok := env.Run.LookPath("dnf"); !ok {
		tool = "yum"
	}
	args := []string{"check-update", "-q"}
	switch {
	case mode == "own":
		if err := os.MkdirAll(filepath.Join(cache, "dnf"), 0o755); err != nil {
			return nil, err
		}
		args = append(args, "--setopt=cachedir="+filepath.Join(cache, "dnf"))
		if opts.Offline {
			args = append(args, "-C")
		}
	case mode == "flag" && opts.Refresh && !opts.Offline:
		args = append(args, "--refresh")
	default:
		args = append(args, "-C")
		staleWarn(env, "/var/cache/dnf", warn)
	}
	res, err := env.Run.Run(ctx, tool, args...)
	if err != nil {
		return nil, err
	}
	// Exit code 100 means updates are available, 0 none, anything else an error.
	if res.ExitCode != 0 && res.ExitCode != 100 {
		return nil, fmt.Errorf("%s check-update: %s", tool, strings.TrimSpace(string(res.Stderr)))
	}
	return ParseDnfCheckUpdate(string(res.Stdout)), nil
}

// ParseDnfCheckUpdate parses `dnf check-update -q`:
//
//	openssl.x86_64    1:3.0.7-27.el9    baseos
func ParseDnfCheckUpdate(out string) map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(line, " ") {
			continue
		}
		if strings.HasPrefix(f[0], "Obsoleting") || strings.HasPrefix(f[0], "Security:") {
			continue
		}
		name := f[0]
		if i := strings.LastIndex(name, "."); i > 0 {
			name = name[:i]
		}
		m[name] = f[1]
	}
	return m
}

func apkUpdates(ctx context.Context, env *scan.Env, mode string, opts Options, warn func(string, ...any)) (map[string]string, error) {
	if mode == "own" {
		warn("apk has no private index option; using the system index")
	}
	if mode == "flag" && opts.Refresh && !opts.Offline {
		if res, err := env.Run.Run(ctx, "apk", "update", "-q"); err != nil || res.ExitCode != 0 {
			return nil, errors.Join(err, fmt.Errorf("apk update failed: %s", strings.TrimSpace(string(res.Stderr))))
		}
	} else {
		staleWarn(env, "/var/cache/apk", warn)
	}
	out, err := run(ctx, env.Run, "apk", "version", "-l", "<")
	if err != nil {
		return nil, err
	}
	return ParseApkVersion(out), nil
}

// ParseApkVersion parses `apk version -l '<'`:
//
//	busybox-1.36.1-r15    < 1.36.1-r20
func ParseApkVersion(out string) map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[1] != "<" {
			continue
		}
		// name-version-rN: the version starts at the second to last dash.
		nv := f[0]
		i := strings.LastIndex(nv, "-")
		if i <= 0 {
			continue
		}
		j := strings.LastIndex(nv[:i], "-")
		if j <= 0 {
			continue
		}
		m[nv[:j]] = f[2]
	}
	return m
}

func pacmanUpdates(ctx context.Context, env *scan.Env, mode string, warn func(string, ...any)) (map[string]string, error) {
	// pacman -Sy would leave the system in a partial upgrade state, so the
	// index is never refreshed in place. checkupdates (pacman-contrib) syncs
	// a private copy of the databases instead.
	if _, ok := env.Run.LookPath("checkupdates"); ok && mode != "system" {
		res, err := env.Run.RunEnv(ctx, []string{"CHECKUPDATES_DB=" + filepath.Join(env.Config.General.CacheDir, "index", "pacman")}, "checkupdates")
		if err != nil {
			return nil, err
		}
		// Exit code 2 means no updates.
		if res.ExitCode != 0 && res.ExitCode != 2 {
			return nil, fmt.Errorf("checkupdates: %s", strings.TrimSpace(string(res.Stderr)))
		}
		return ParsePacmanUpdates(string(res.Stdout)), nil
	}
	if mode != "system" {
		warn("checkupdates (pacman-contrib) not installed; using the system database")
	}
	staleWarn(env, "/var/lib/pacman/sync", warn)
	out, err := run(ctx, env.Run, "pacman", "-Qu")
	if err != nil {
		return nil, err
	}
	return ParsePacmanUpdates(out), nil
}

// ParsePacmanUpdates parses `checkupdates` or `pacman -Qu`:
//
//	openssl 3.3.1-1 -> 3.3.2-1
func ParsePacmanUpdates(out string) map[string]string {
	m := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[2] == "->" {
			m[f[0]] = f[3]
		}
	}
	return m
}
