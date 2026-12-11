// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package hardening

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

func write(t *testing.T, root, p, data string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, root string, fake *sysx.FakeRunner, family host.Family) *report.Report {
	t.Helper()
	cfg := config.Default()
	cfg.Rules.Dir = ""
	env := &scan.Env{
		Config: cfg,
		FS:     sysx.FS{Root: root},
		Run:    fake,
		Host:   host.Info{OS: host.OS{ID: string(family), Family: family}},
		Now:    func() time.Time { return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC) },
	}
	eng := &scan.Engine{Modules: []scan.Module{New()}}
	return eng.Run(context.Background(), env)
}

func byCheck(rep *report.Report) map[string][]finding.Finding {
	out := map[string][]finding.Finding{}
	for _, f := range rep.Findings {
		out[f.Check] = append(out[f.Check], f)
	}
	return out
}

func TestHardeningFindings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n", 0o644)
	write(t, root, "/etc/shadow", "root:$6$abc:19000:0:99999:7:::\ntoor:!:19000::::::\nalice::19000::::::\nbob:$6$x:19000::::::\ndaemon:*:19000::::::\n", 0o640)
	write(t, root, "/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) NOPASSWD: ALL\n", 0o440)
	write(t, root, "/etc/sudoers.d/deploy", "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n", 0o440)
	write(t, root, "/etc/sudoers.d/README.txt", "deploy ALL=(root) NOPASSWD: ALL\n", 0o440)
	write(t, root, "/sys/module/apparmor/parameters/enabled", "Y\n", 0o644)
	write(t, root, "/sys/kernel/security/apparmor/profiles", "/usr/sbin/cupsd (complain)\n", 0o644)
	write(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"0\";\n", 0o644)
	write(t, root, "/proc/sys/kernel/randomize_va_space", "0\n", 0o644)
	// lastlog: bob (uid 1001) logged in long ago, alice never.
	ll := make([]byte, 292*1002)
	binary.LittleEndian.PutUint32(ll[292*1001:], uint32(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).Unix()))
	write(t, root, "/var/log/lastlog", string(ll), 0o644)

	fake := sysx.NewFake()
	fake.Set("timedatectl show -p NTPSynchronized --value", "no\n")
	fake.Set("sshd -T", "passwordauthentication yes\npermitrootlogin no\n")

	rep := run(t, root, fake, host.FamilyDebian)
	got := byCheck(rep)

	expect := map[string]finding.Severity{
		"accounts.uid0":           finding.Critical,
		"accounts.empty_password": finding.Critical,
		"mac.enforcing":           finding.Medium,
		"firewall.active":         finding.Medium,
		"updates.automatic":       finding.Medium,
		"time.sync":               finding.Medium,
		"sysctl-aslr":             finding.High,
		"sshd-password-auth":      finding.High,
		"accounts.unused":         finding.Low,
	}
	for check, sev := range expect {
		fs := got[check]
		if len(fs) == 0 {
			t.Errorf("missing finding %s", check)
			continue
		}
		if fs[0].Severity != sev {
			t.Errorf("%s: severity %s, want %s", check, fs[0].Severity, sev)
		}
	}
	if n := len(got["sudo.nopasswd"]); n != 2 {
		t.Errorf("sudo.nopasswd findings = %d, want 2 (README.txt is skipped)", n)
	}
	for _, f := range got["sudo.nopasswd"] {
		if f.Subject == "/etc/sudoers:%sudo ALL=(ALL) NOPASSWD: ALL" && f.Severity != finding.High {
			t.Errorf("NOPASSWD ALL should be high: %+v", f)
		}
	}
	if fs := got["accounts.unused"]; len(fs) != 1 || fs[0].Subject != "bob" {
		t.Errorf("unused accounts = %+v (alice has no usable password and no keys)", fs)
	}
	if _, ok := got["sshd-permit-root-login"]; ok {
		t.Error("permitrootlogin no should pass")
	}
	if len(rep.Errors) > 0 {
		t.Errorf("errors: %+v", rep.Errors)
	}
}

func TestFirewallDetection(t *testing.T) {
	ctx := context.Background()
	f := sysx.NewFake().Set("ufw status", "Status: active\n")
	if fw := DetectFirewall(ctx, f); !fw.Active || fw.Name != "ufw" {
		t.Errorf("ufw: %+v", fw)
	}
	f = sysx.NewFake().Set("ufw status", "Status: inactive\n").
		Set("nft list ruleset", "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n")
	if fw := DetectFirewall(ctx, f); !fw.Active || fw.Name != "nftables" {
		t.Errorf("nft: %+v", fw)
	}
	f = sysx.NewFake().Set("iptables -S", "-P INPUT ACCEPT\n-P FORWARD DROP\n-A FORWARD -j DOCKER\n")
	if fw := DetectFirewall(ctx, f); fw.Active {
		t.Errorf("docker-only iptables should not count: %+v", fw)
	}
}

func TestParseSudoersContinuation(t *testing.T) {
	rs := ParseSudoers("/etc/sudoers", "# NOPASSWD: ALL\nops ALL=(ALL) \\\n  NOPASSWD: /bin/ls, ALL\n")
	if len(rs) != 1 || !rs[0].All || rs[0].Line != 2 {
		t.Fatalf("got %+v", rs)
	}
}
