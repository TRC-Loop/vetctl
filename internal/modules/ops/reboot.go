// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ops

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

func checkReboot(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	if env.Host.Container {
		r.Debug("container: reboot checks do not apply")
		return
	}
	r.AddTotal(1)
	found := false
	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if !env.FS.Exists(p) {
			continue
		}
		detail := "The package manager flagged that a reboot is needed to finish updates."
		if pkgs, err := env.FS.ReadString(p + ".pkgs"); err == nil && pkgs != "" {
			list := strings.Fields(pkgs)
			detail += " Packages: " + strings.Join(uniq(list), ", ") + "."
		}
		r.Find(finding.Finding{
			Check: "reboot.required", Subject: "reboot-required", Severity: finding.Medium,
			Title:  "Reboot required to finish updates",
			Detail: detail,
			Fix:    &finding.Fix{Commands: []string{"systemctl reboot"}, Note: "Reboot in a maintenance window."},
		})
		found = true
		break
	}
	if !found {
		found = checkKernel(env, r)
	}
	if !found && env.Host.OS.Family == host.FamilyRHEL {
		if _, ok := env.Run.LookPath("needs-restarting"); ok {
			if res, err := env.Run.Run(ctx, "needs-restarting", "-r"); err == nil && res.ExitCode == 1 {
				r.Find(finding.Finding{
					Check: "reboot.required", Subject: "needs-restarting", Severity: finding.Medium,
					Title:  "Reboot required to finish updates",
					Detail: strings.TrimSpace(string(res.Stdout)),
					Fix:    &finding.Fix{Commands: []string{"needs-restarting -r", "systemctl reboot"}},
				})
				found = true
			}
		}
	}
	if !found {
		r.Pass("reboot.required", "no reboot pending")
	}
}

// checkKernel compares the running kernel with the installed ones.
func checkKernel(env *scan.Env, r *scan.Reporter) bool {
	running := env.Host.Kernel
	if running == "" {
		return false
	}
	var installed []string
	for _, dir := range []string{"/lib/modules", "/usr/lib/modules"} {
		entries, err := env.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && !contains(installed, e.Name()) {
				installed = append(installed, e.Name())
			}
		}
	}
	if len(installed) == 0 {
		return false
	}
	newest := installed[0]
	for _, k := range installed[1:] {
		if compareVersions(k, newest) > 0 {
			newest = k
		}
	}
	if compareVersions(newest, running) > 0 {
		r.Find(finding.Finding{
			Check: "reboot.kernel", Subject: newest, Severity: finding.Medium,
			Title:    fmt.Sprintf("Running kernel %s, newer %s installed", running, newest),
			Detail:   "Kernel security fixes only apply after a reboot into the new kernel.",
			Evidence: map[string]any{"running": running, "newest": newest},
			Fix:      &finding.Fix{Commands: []string{"systemctl reboot"}, Note: "Reboot in a maintenance window."},
		})
		return true
	}
	if !contains(installed, running) {
		r.Find(finding.Finding{
			Check: "reboot.kernel", Subject: running + " removed", Severity: finding.Medium,
			Title:  fmt.Sprintf("Modules of the running kernel %s were removed", running),
			Detail: "The running kernel was upgraded or removed; new kernel modules cannot be loaded until a reboot.",
			Fix:    &finding.Fix{Commands: []string{"systemctl reboot"}},
		})
		return true
	}
	return false
}

// compareVersions compares version strings segment by segment: runs of
// digits numerically, everything else lexically. Returns -1, 0 or 1.
func compareVersions(a, b string) int {
	as, bs := segments(a), segments(b)
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		xd, yd := isDigits(x), isDigits(y)
		switch {
		case xd && yd:
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
			if x != y {
				return strings.Compare(x, y)
			}
		case xd != yd:
			// A number sorts after text ("5.10.0" > "5.10.rc1").
			if xd {
				return 1
			}
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return sign(len(as) - len(bs))
}

func segments(s string) []string {
	var out []string
	cur := strings.Builder{}
	digit := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, c := range s {
		switch {
		case unicode.IsDigit(c):
			if !digit {
				flush()
			}
			digit = true
			cur.WriteRune(c)
		case unicode.IsLetter(c):
			if digit {
				flush()
			}
			digit = false
			cur.WriteRune(c)
		default:
			flush()
			digit = false
		}
	}
	flush()
	return out
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func uniq(list []string) []string {
	var out []string
	for _, v := range list {
		if !contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
