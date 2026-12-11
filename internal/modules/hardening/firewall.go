// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package hardening

import (
	"context"
	"regexp"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Firewall describes the detected host firewall.
type Firewall struct {
	Name   string // ufw, firewalld, nftables, iptables or ""
	Active bool
	Detail string
}

var (
	nftInputDrop = regexp.MustCompile(`(?m)hook input .*policy drop`)
	nftDropRule  = regexp.MustCompile(`(?m)^\s+.*\b(drop|reject)\b`)
	iptInputDrop = regexp.MustCompile(`(?m)^-P INPUT (DROP|REJECT)`)
	iptDropRule  = regexp.MustCompile(`(?m)^-A (INPUT|ufw-\S+|f2b-\S+|INPUT_\S+) .*-j (DROP|REJECT)`)
)

// DetectFirewall finds an active host firewall: ufw, firewalld, an nftables
// ruleset or iptables rules that drop inbound traffic.
func DetectFirewall(ctx context.Context, run sysx.Runner) Firewall {
	// ufw installed but inactive falls through: other tools may still filter.
	if res, err := run.Run(ctx, "ufw", "status"); err == nil && strings.Contains(string(res.Stdout), "Status: active") {
		return Firewall{Name: "ufw", Active: true}
	}
	if res, err := run.Run(ctx, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(string(res.Stdout)) == "running" {
		return Firewall{Name: "firewalld", Active: true}
	}
	if res, err := run.Run(ctx, "nft", "list", "ruleset"); err == nil && res.ExitCode == 0 {
		out := string(res.Stdout)
		if nftInputDrop.MatchString(out) || (strings.Contains(out, "hook input") && nftDropRule.MatchString(out)) {
			return Firewall{Name: "nftables", Active: true}
		}
	}
	for _, cmd := range []string{"iptables", "iptables-legacy"} {
		if res, err := run.Run(ctx, cmd, "-S"); err == nil && res.ExitCode == 0 {
			out := string(res.Stdout)
			if iptInputDrop.MatchString(out) || iptDropRule.MatchString(out) {
				return Firewall{Name: "iptables", Active: true}
			}
		}
	}
	return Firewall{}
}

func checkFirewall(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	if env.Host.Container {
		return
	}
	r.AddTotal(1)
	fw := DetectFirewall(ctx, env.Run)
	if fw.Active {
		r.Pass("firewall.active", fw.Name+" firewall is active")
		return
	}
	cmds := []string{"ufw default deny incoming", "ufw allow OpenSSH", "ufw enable"}
	note := "Allow SSH before enabling the firewall, or you lock yourself out."
	if env.Host.OS.Family == "rhel" {
		cmds = []string{"systemctl enable --now firewalld", "firewall-cmd --list-all"}
		note = "firewalld allows SSH in the default zone; check other services you need."
	}
	r.Find(finding.Finding{
		Check:    "firewall.active",
		Subject:  "host",
		Severity: finding.Medium,
		Title:    "No active host firewall",
		Detail: "No ufw, firewalld, nftables or iptables rules that drop inbound traffic were found. " +
			"Every service that listens on a public address is reachable from the internet.",
		Fix: &finding.Fix{Commands: cmds, Note: note},
		References: []string{
			"https://wiki.ubuntu.com/UncomplicatedFirewall",
			"https://firewalld.org/documentation/",
		},
	})
}
