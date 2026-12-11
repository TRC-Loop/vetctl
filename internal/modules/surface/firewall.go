// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package surface

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Firewall is what vetctl knows about the host firewall.
type Firewall struct {
	Name   string // ufw, firewalld or ""
	Active bool
	// Known is true when the allowed ports could be read, so a public
	// socket that is not allowed is known to be filtered.
	Known   bool
	allowed map[string]bool // "22/tcp", "53/udp"
}

// Allows reports whether the firewall lets proto/port in. With an unknown
// or inactive firewall it returns true (nothing proves it is filtered).
func (f Firewall) Allows(proto string, port int) bool {
	if !f.Active || !f.Known {
		return true
	}
	p := strconv.Itoa(port)
	return f.allowed[p+"/"+proto] || f.allowed[p]
}

var ufwApps = map[string][]string{
	"openssh":             {"22/tcp"},
	"nginx full":          {"80/tcp", "443/tcp"},
	"nginx http":          {"80/tcp"},
	"nginx https":         {"443/tcp"},
	"nginx quic":          {"443/udp"},
	"apache":              {"80/tcp"},
	"apache full":         {"80/tcp", "443/tcp"},
	"apache secure":       {"443/tcp"},
	"www":                 {"80/tcp"},
	"www full":            {"80/tcp", "443/tcp"},
	"www secure":          {"443/tcp"},
	"postfix":             {"25/tcp"},
	"dovecot imap":        {"143/tcp"},
	"dovecot secure imap": {"993/tcp"},
}

var firewalldServices = map[string][]string{
	"ssh": {"22/tcp"}, "http": {"80/tcp"}, "https": {"443/tcp"}, "http3": {"443/udp"},
	"dhcpv6-client": {"546/udp"}, "dhcp": {"67/udp"}, "dns": {"53/tcp", "53/udp"},
	"cockpit": {"9090/tcp"}, "mdns": {"5353/udp"}, "smtp": {"25/tcp"}, "smtps": {"465/tcp"},
	"imaps": {"993/tcp"}, "pop3s": {"995/tcp"}, "mysql": {"3306/tcp"}, "postgresql": {"5432/tcp"},
	"redis": {"6379/tcp"}, "wireguard": {"51820/udp"}, "ntp": {"123/udp"},
}

var multiSpace = regexp.MustCompile(`\s{2,}`)

// DetectFirewall checks ufw, then firewalld.
func DetectFirewall(ctx context.Context, run sysx.Runner) Firewall {
	if res, err := run.Run(ctx, "ufw", "status", "verbose"); err == nil && res.ExitCode == 0 {
		if fw := ParseUFW(string(res.Stdout)); fw.Active {
			return fw
		}
	}
	if res, err := run.Run(ctx, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(string(res.Stdout)) == "running" {
		fw := Firewall{Name: "firewalld", Active: true, allowed: map[string]bool{}}
		ports, err1 := run.Run(ctx, "firewall-cmd", "--list-ports")
		svcs, err2 := run.Run(ctx, "firewall-cmd", "--list-services")
		if err1 == nil && err2 == nil && ports.ExitCode == 0 && svcs.ExitCode == 0 {
			fw.Known = true
			for _, p := range strings.Fields(string(ports.Stdout)) {
				addPortSpec(fw.allowed, p)
			}
			for _, s := range strings.Fields(string(svcs.Stdout)) {
				specs, ok := firewalldServices[s]
				if !ok {
					// An unknown service could open anything: stop claiming knowledge.
					fw.Known = false
				}
				for _, p := range specs {
					fw.allowed[p] = true
				}
			}
		}
		return fw
	}
	return Firewall{}
}

// ParseUFW parses `ufw status verbose`.
func ParseUFW(out string) Firewall {
	fw := Firewall{Name: "ufw", allowed: map[string]bool{}}
	known := true
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Status:"):
			fw.Active = strings.Contains(line, "active") && !strings.Contains(line, "inactive")
			continue
		case strings.HasPrefix(line, "Default:"):
			if strings.Contains(line, "allow (incoming)") {
				known = false // default allow: every port is open
			}
			continue
		}
		cols := multiSpace.Split(line, -1)
		if len(cols) < 2 {
			continue
		}
		action := strings.ToUpper(cols[1])
		if !strings.HasPrefix(action, "ALLOW") && !strings.HasPrefix(action, "LIMIT") {
			continue
		}
		if strings.Contains(action, "OUT") && !strings.Contains(action, "IN") {
			continue
		}
		spec := strings.TrimSpace(strings.TrimSuffix(cols[0], "(v6)"))
		if specs, ok := ufwApps[strings.ToLower(spec)]; ok {
			for _, p := range specs {
				fw.allowed[p] = true
			}
			continue
		}
		if spec == "" || (spec[0] < '0' || spec[0] > '9') {
			if strings.EqualFold(spec, "Anywhere") {
				known = false // allow from a host to all ports
			}
			continue
		}
		addPortSpec(fw.allowed, spec)
	}
	fw.Known = known
	return fw
}

// addPortSpec adds "80", "80/tcp", "80,443/tcp" or "6000:6007/tcp" (and
// firewalld's "6000-6007/tcp").
func addPortSpec(m map[string]bool, spec string) {
	ports, proto, _ := strings.Cut(spec, "/")
	for p := range strings.SplitSeq(ports, ",") {
		lo, hi, isRange := strings.Cut(p, ":")
		if !isRange {
			lo, hi, isRange = strings.Cut(p, "-")
		}
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil || b < a || b-a > 65535 {
				continue
			}
		}
		for n := a; n <= b; n++ {
			key := strconv.Itoa(n)
			if proto != "" {
				key += "/" + proto
			}
			m[key] = true
		}
	}
}
