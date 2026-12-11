// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package trust

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Change is one package file that differs from the package database.
type Change struct {
	Path    string `json:"path"`
	Reason  string `json:"reason"` // checksum, size, missing
	Package string `json:"package,omitempty"`
}

var binaryPrefixes = []string{
	"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/lib32/",
	"/lib/", "/lib64/", "/lib32/", "/usr/libexec/", "/boot/",
}

var ignoredPrefixes = []string{
	"/etc/", "/var/", "/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/", "/usr/share/info/",
	"/usr/share/lintian/", "/usr/lib/python3/dist-packages/__pycache__",
}

// isBinaryPath reports whether p holds executables or libraries.
func isBinaryPath(p string) bool {
	for _, pre := range binaryPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

func ignored(p string) bool {
	if strings.HasSuffix(p, ".pyc") || strings.Contains(p, "/__pycache__/") {
		return true
	}
	for _, pre := range ignoredPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// ParseVerify parses `dpkg --verify` and `rpm -Va` output. Both print a
// 9 character attribute field (position 3 is the digest), an optional file
// type ("c" marks config files) and the path, or "missing" and the path.
func ParseVerify(out string) []Change {
	var res []Change
	for line := range strings.SplitSeq(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		p := fields[len(fields)-1]
		if !strings.HasPrefix(p, "/") {
			continue
		}
		attrs := fields[0]
		conf := len(fields) >= 3 && (fields[1] == "c" || fields[1] == "g")
		if conf {
			continue
		}
		switch {
		case attrs == "missing":
			res = append(res, Change{Path: p, Reason: "missing"})
		case len(attrs) == 9 && attrs[2] == '5':
			res = append(res, Change{Path: p, Reason: "checksum"})
		case len(attrs) == 9 && attrs[0] == 'S':
			res = append(res, Change{Path: p, Reason: "size"})
		}
	}
	return res
}

// ParsePacmanQkk parses `pacman -Qkk` warnings.
func ParsePacmanQkk(out string) []Change {
	var res []Change
	for line := range strings.SplitSeq(out, "\n") {
		rest, ok := strings.CutPrefix(line, "warning: ")
		if !ok {
			continue
		}
		pkg, rest, ok := strings.Cut(rest, ": ")
		if !ok {
			continue
		}
		open := strings.LastIndex(rest, " (")
		if open < 0 {
			continue
		}
		p, reason := rest[:open], strings.TrimSuffix(rest[open+2:], ")")
		switch {
		case strings.Contains(reason, "checksum mismatch"):
			res = append(res, Change{Path: p, Reason: "checksum", Package: pkg})
		case strings.Contains(reason, "Size mismatch"):
			res = append(res, Change{Path: p, Reason: "size", Package: pkg})
		case strings.Contains(reason, "No such file"):
			res = append(res, Change{Path: p, Reason: "missing", Package: pkg})
		}
	}
	return res
}

// ParseApkAudit parses `apk audit --system` output ("U usr/bin/x").
func ParseApkAudit(out string) []Change {
	var res []Change
	for line := range strings.SplitSeq(out, "\n") {
		code, p, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		p = "/" + strings.TrimPrefix(strings.TrimSpace(p), "/")
		switch code {
		case "U":
			res = append(res, Change{Path: p, Reason: "checksum"})
		case "D":
			res = append(res, Change{Path: p, Reason: "missing"})
		}
	}
	return res
}

// verifyCommand runs the integrity check of the host's package manager.
func verifyCommand(ctx context.Context, env *scan.Env) (string, []Change, error) {
	run := func(name string, args ...string) (string, error) {
		res, err := env.Run.Run(ctx, name, args...)
		if err != nil {
			return "", err
		}
		// These tools exit non-zero when they find changes.
		if res.ExitCode != 0 && len(res.Stdout) == 0 && len(res.Stderr) > 0 {
			return "", fmt.Errorf("%s: %s", name, strings.TrimSpace(string(res.Stderr)))
		}
		return string(res.Stdout), nil
	}
	switch env.Host.OS.Family {
	case host.FamilyDebian:
		out, err := run("dpkg", "--verify")
		return "dpkg --verify", ParseVerify(out), err
	case host.FamilyRHEL:
		out, err := run("rpm", "-Va", "--nomtime", "--nodeps", "--noscripts")
		return "rpm -Va", ParseVerify(out), err
	case host.FamilyArch:
		res, err := env.Run.Run(ctx, "pacman", "-Qkk")
		if err != nil {
			return "pacman -Qkk", nil, err
		}
		// pacman prints the warnings on stderr.
		return "pacman -Qkk", ParsePacmanQkk(string(res.Stdout) + "\n" + string(res.Stderr)), nil
	case host.FamilyAlpine:
		out, err := run("apk", "audit", "--system")
		return "apk audit --system", ParseApkAudit(out), err
	}
	return "", nil, nil
}

func checkIntegrity(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	tool, changes, err := verifyCommand(ctx, env)
	if tool == "" {
		r.Debug("integrity: no package manager check for %s", env.Host.OS.ID)
		return
	}
	if errors.Is(err, sysx.ErrNotFound) {
		r.Debug("integrity: %s not available", tool)
		return
	}
	if err != nil {
		r.Error(fmt.Errorf("integrity check (%s): %w", tool, err))
		return
	}
	r.Info("%s checked", tool)
	var bin, other []Change
	for _, c := range changes {
		if ignored(c.Path) {
			continue
		}
		if isBinaryPath(c.Path) {
			bin = append(bin, c)
		} else if c.Reason != "missing" {
			other = append(other, c)
		}
	}
	r.AddTotal(1)
	if len(bin)+len(other) == 0 {
		r.Pass("integrity.files", "package files match the package database ("+tool+")")
		return
	}
	fix := &finding.Fix{
		Note: "Find the owning package and reinstall it, then work out how the file was changed. " +
			"An unexplained change to a binary can mean a compromise: compare with a known good system first.",
	}
	switch env.Host.OS.Family {
	case host.FamilyDebian:
		fix.Commands = []string{"dpkg -S <file>", "apt install --reinstall <package>"}
	case host.FamilyRHEL:
		fix.Commands = []string{"rpm -qf <file>", "dnf reinstall <package>"}
	case host.FamilyArch:
		fix.Commands = []string{"pacman -Qo <file>", "pacman -S <package>"}
	case host.FamilyAlpine:
		fix.Commands = []string{"apk info --who-owns <file>", "apk fix <package>"}
	}
	// Report binaries one by one (each is worth an alert), unless there are
	// so many that a package was probably upgraded outside the package manager.
	const perFileLimit = 25
	if len(bin) > 0 && len(bin) <= perFileLimit {
		r.AddTotal(len(bin) - 1)
		for _, c := range bin {
			sev := finding.High
			if c.Reason == "missing" {
				sev = finding.Medium
			}
			r.Find(finding.Finding{
				Check:    "integrity.binary",
				Subject:  c.Path,
				Severity: sev,
				Title:    fmt.Sprintf("package file %s: %s differs from package", c.Path, c.Reason),
				Detail: fmt.Sprintf("%s reports that %s (%s) no longer matches the installed package. "+
					"Executables and libraries should never change outside the package manager.", tool, c.Path, c.Reason),
				Fix:      fix,
				Evidence: map[string]any{"tool": tool, "reason": c.Reason, "package": c.Package},
			})
		}
	} else if len(bin) > perFileLimit {
		r.Find(finding.Finding{
			Check:    "integrity.binary",
			Subject:  "many",
			Severity: finding.High,
			Title:    fmt.Sprintf("%d package binaries and libraries differ from their packages", len(bin)),
			Detail:   fmt.Sprintf("%s reports %d changed or missing files in binary and library directories.", tool, len(bin)),
			Fix:      fix,
			Evidence: map[string]any{"tool": tool, "files": limitChanges(bin, 200)},
		})
	}
	if len(other) > 0 {
		if len(bin) > 0 {
			r.AddTotal(1)
		}
		r.Find(finding.Finding{
			Check:    "integrity.other",
			Subject:  "files",
			Severity: finding.Low,
			Title:    fmt.Sprintf("%d other package files differ from their packages", len(other)),
			Detail:   fmt.Sprintf("%s reports changed files outside binary, library and configuration directories.", tool),
			Fix:      fix,
			Evidence: map[string]any{"tool": tool, "files": limitChanges(other, 200)},
		})
	}
}

func limitChanges(cs []Change, n int) []string {
	var out []string
	for i, c := range cs {
		if i == n {
			out = append(out, fmt.Sprintf("... %d more", len(cs)-n))
			break
		}
		out = append(out, c.Path+" ("+c.Reason+")")
	}
	return out
}
