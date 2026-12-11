// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package hardening

import (
	"context"
	"fmt"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// checkMAC verifies that AppArmor or SELinux is enabled and enforcing.
func checkMAC(_ context.Context, env *scan.Env, r *scan.Reporter) {
	if env.Host.Container {
		return // the host kernel's LSM applies, not ours
	}
	r.AddTotal(1)
	const check = "mac.enforcing"

	if v, err := env.FS.ReadString("/sys/fs/selinux/enforce"); err == nil {
		if v == "1" {
			r.Pass(check, "SELinux is enforcing")
			return
		}
		r.Find(finding.Finding{
			Check:    check,
			Subject:  "selinux",
			Severity: finding.Medium,
			Title:    "SELinux is in permissive mode",
			Detail:   "SELinux is loaded but only logs policy violations instead of blocking them.",
			Fix: &finding.Fix{
				Commands: []string{"setenforce 1"},
				Diff:     "--- /etc/selinux/config\n+++ /etc/selinux/config\n-SELINUX=permissive\n+SELINUX=enforcing",
				Note:     "Check the audit log (ausearch -m avc) for denials first, or services may break.",
			},
			References: []string{"https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/"},
		})
		return
	}

	if v, err := env.FS.ReadString("/sys/module/apparmor/parameters/enabled"); err == nil && strings.HasPrefix(v, "Y") {
		enforce, complain := 0, 0
		if b, err := env.FS.ReadFile("/sys/kernel/security/apparmor/profiles"); err == nil {
			for line := range strings.SplitSeq(string(b), "\n") {
				switch {
				case strings.HasSuffix(line, "(enforce)"):
					enforce++
				case strings.HasSuffix(line, "(complain)"):
					complain++
				}
			}
		} else {
			// Not readable (not root): enabled is all we know.
			r.Pass(check, "AppArmor is enabled")
			return
		}
		if enforce > 0 {
			r.Pass(check, fmt.Sprintf("AppArmor is enforcing %d profiles", enforce))
			return
		}
		r.Find(finding.Finding{
			Check:    check,
			Subject:  "apparmor",
			Severity: finding.Medium,
			Title:    "AppArmor is enabled but no profile is enforced",
			Detail:   fmt.Sprintf("AppArmor is active with %d profiles in complain mode and none in enforce mode, so it blocks nothing.", complain),
			Fix: &finding.Fix{
				Commands: []string{"aa-status", "aa-enforce /etc/apparmor.d/*"},
				Note:     "Enforce profiles one by one and watch the logs for denials.",
			},
			References: []string{"https://gitlab.com/apparmor/apparmor/-/wikis/Documentation"},
		})
		return
	}

	r.Find(finding.Finding{
		Check:    check,
		Subject:  "none",
		Severity: finding.Medium,
		Title:    "No mandatory access control (AppArmor or SELinux) is active",
		Detail: "Neither AppArmor nor SELinux is enabled. They confine services such as web " +
			"servers so a compromised service cannot read or change the rest of the system.",
		Fix: &finding.Fix{
			Note: "Debian and Ubuntu: install apparmor and apparmor-profiles and reboot. RHEL family: set SELINUX=enforcing in /etc/selinux/config and reboot (relabelling takes a while).",
			Commands: []string{
				"apt install apparmor apparmor-utils apparmor-profiles",
			},
		},
	})
}
