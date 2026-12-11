// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package hardening

import (
	"context"
	"regexp"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

var aptUnattended = regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"([^"]*)"`)

// aptAutoUpgrades returns the effective APT::Periodic::Unattended-Upgrade
// value from /etc/apt/apt.conf.d (later files win).
func aptAutoUpgrades(fsys sysx.FS) string {
	files, _ := fsys.Glob("/etc/apt/apt.conf.d/*")
	val := ""
	for _, f := range files {
		b, err := fsys.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range aptUnattended.FindAllStringSubmatch(string(b), -1) {
			val = m[1]
		}
	}
	return val
}

func timerEnabled(ctx context.Context, run sysx.Runner, units ...string) bool {
	for _, u := range units {
		res, err := run.Run(ctx, "systemctl", "is-enabled", u)
		if err == nil && strings.TrimSpace(string(res.Stdout)) == "enabled" {
			return true
		}
	}
	return false
}

func checkAutoUpdates(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	const check = "updates.automatic"
	switch env.Host.OS.Family {
	case host.FamilyDebian:
		r.AddTotal(1)
		installed := env.FS.Exists("/usr/bin/unattended-upgrade") || env.FS.Exists("/usr/bin/unattended-upgrades")
		val := aptAutoUpgrades(env.FS)
		if installed && val != "" && val != "0" {
			r.Pass(check, "unattended-upgrades installs security updates automatically")
			return
		}
		detail := "unattended-upgrades is not installed."
		if installed {
			detail = "unattended-upgrades is installed but APT::Periodic::Unattended-Upgrade is not enabled."
		}
		r.Find(finding.Finding{
			Check:    check,
			Subject:  "apt",
			Severity: finding.Medium,
			Title:    "automatic security updates are not enabled",
			Detail:   detail + " Security fixes are only installed when someone remembers to.",
			Fix: &finding.Fix{
				Commands: []string{"apt install unattended-upgrades", "dpkg-reconfigure -plow unattended-upgrades"},
				Diff:     "--- /etc/apt/apt.conf.d/20auto-upgrades\n+++ /etc/apt/apt.conf.d/20auto-upgrades\n+APT::Periodic::Update-Package-Lists \"1\";\n+APT::Periodic::Unattended-Upgrade \"1\";",
			},
			References: []string{"https://wiki.debian.org/UnattendedUpgrades"},
		})
	case host.FamilyRHEL:
		r.AddTotal(1)
		if timerEnabled(ctx, env.Run, "dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer", "yum-cron.service") {
			r.Pass(check, "dnf-automatic installs updates automatically")
			return
		}
		r.Find(finding.Finding{
			Check:    check,
			Subject:  "dnf",
			Severity: finding.Medium,
			Title:    "automatic security updates are not enabled",
			Detail:   "Neither dnf-automatic nor yum-cron is enabled. Security fixes are only installed when someone remembers to.",
			Fix: &finding.Fix{
				Commands: []string{"dnf install dnf-automatic", "systemctl enable --now dnf-automatic-install.timer"},
				Diff:     "--- /etc/dnf/automatic.conf\n+++ /etc/dnf/automatic.conf\n-upgrade_type = default\n+upgrade_type = security\n-apply_updates = no\n+apply_updates = yes",
			},
			References: []string{"https://dnf.readthedocs.io/en/latest/automatic.html"},
		})
	default:
		r.Debug("automatic updates: no check for %s", env.Host.OS.ID)
	}
}

func checkTimeSync(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	if env.Host.Container {
		return
	}
	const check = "time.sync"
	if res, err := env.Run.Run(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err == nil && res.ExitCode == 0 {
		r.AddTotal(1)
		if strings.TrimSpace(string(res.Stdout)) == "yes" {
			r.Pass(check, "system clock is synchronized (NTP)")
			return
		}
		r.Find(timeFinding("timedatectl reports the clock is not synchronized."))
		return
	}
	if res, err := env.Run.Run(ctx, "chronyc", "tracking"); err == nil {
		r.AddTotal(1)
		if res.ExitCode == 0 && strings.Contains(string(res.Stdout), "Leap status     : Normal") {
			r.Pass(check, "system clock is synchronized (chrony)")
			return
		}
		r.Find(timeFinding("chrony is installed but not synchronized."))
		return
	}
	if res, err := env.Run.Run(ctx, "ntpq", "-pn"); err == nil {
		r.AddTotal(1)
		if res.ExitCode == 0 && strings.Contains(string(res.Stdout), "\n*") {
			r.Pass(check, "system clock is synchronized (ntpd)")
			return
		}
		r.Find(timeFinding("ntpd has no selected time source."))
		return
	}
	r.Debug("no timedatectl, chronyc or ntpq: cannot check time sync")
}

func timeFinding(why string) finding.Finding {
	return finding.Finding{
		Check:    "time.sync",
		Subject:  "clock",
		Severity: finding.Medium,
		Title:    "system clock is not synchronized",
		Detail: why + " A drifting clock breaks TLS certificate checks, TOTP codes and log " +
			"correlation, and makes login times in reports unreliable.",
		Fix: &finding.Fix{
			Commands: []string{"timedatectl set-ntp true", "timedatectl timesync-status"},
			Note:     "Or install and enable chrony.",
		},
	}
}
