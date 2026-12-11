// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package trust

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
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
}

func TestParseVerify(t *testing.T) {
	out := "??5??????   /usr/bin/ls\n??5?????? c /etc/ssh/sshd_config\nmissing     /usr/share/doc/x/README\nS.5....T.    /usr/lib/libfoo.so.1\n"
	cs := ParseVerify(out)
	if len(cs) != 3 || cs[0].Path != "/usr/bin/ls" || cs[0].Reason != "checksum" || cs[1].Reason != "missing" {
		t.Fatalf("got %+v", cs)
	}
}

func TestParsePacmanQkk(t *testing.T) {
	out := "warning: coreutils: /usr/bin/ls (SHA256 checksum mismatch)\nwarning: bash: /etc/bash.bashrc (Modification time mismatch)\ncoreutils: 300 total files, 1 altered file\n"
	cs := ParsePacmanQkk(out)
	if len(cs) != 1 || cs[0].Package != "coreutils" || cs[0].Path != "/usr/bin/ls" {
		t.Fatalf("got %+v", cs)
	}
}

func TestParseRepos(t *testing.T) {
	apt := ParseAptList("/etc/apt/sources.list", "deb http://deb.debian.org/debian bookworm main\n# deb http://old/ x\ndeb [arch=amd64 trusted=yes] http://repo.example.com/apt stable main\n")
	if len(apt) != 2 || !apt[1].Unsigned || apt[1].Host != "repo.example.com" {
		t.Fatalf("apt: %+v", apt)
	}
	d822 := ParseDeb822("/etc/apt/sources.list.d/docker.sources", "Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: bookworm\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n\nTypes: deb\nURIs: https://x.example\nSuites: s\nEnabled: no\n")
	if len(d822) != 1 || d822[0].Host != "download.docker.com" || d822[0].Suite != "bookworm" {
		t.Fatalf("deb822: %+v", d822)
	}
	yum := ParseYumRepo("/etc/yum.repos.d/x.repo", "[baseos]\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?repo=BaseOS\n[epel-off]\nenabled=0\nbaseurl=https://off.example\n[custom]\nbaseurl=http://custom.example/el9\ngpgcheck=0\n")
	if len(yum) != 2 || yum[1].Host != "custom.example" || !yum[1].Unsigned {
		t.Fatalf("yum: %+v", yum)
	}
	if !isOfficial("deb.debian.org", nil) || isOfficial("evildebian.org", nil) || !isOfficial("pkg.example.com", []string{"example.com"}) {
		t.Error("isOfficial")
	}
}

func TestModule(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/apt/sources.list", "deb http://deb.debian.org/debian bookworm main\n", 0o644)
	write(t, root, "/etc/apt/sources.list.d/ppa.list", "deb https://ppa.launchpadcontent.net/foo/bar/ubuntu noble main\n", 0o644)
	write(t, root, "/etc/apt/sources.list.d/raw.list", "deb [trusted=yes] http://repo.example.com/ ./\n", 0o644)

	fake := sysx.NewFake()
	fake.SetResult("dpkg --verify", sysx.Result{Stdout: []byte("??5??????   /usr/sbin/sshd\n??5?????? c /etc/default/grub\n"), ExitCode: 1})

	cfg := config.Default()
	cfg.Rules.Dir = ""
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: fake,
		Host: host.Info{OS: host.OS{ID: "debian", Family: host.FamilyDebian}}}
	rep := (&scan.Engine{Modules: []scan.Module{New()}}).Run(context.Background(), env)

	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.Check+" "+f.Subject] = f
	}
	want := map[string]finding.Severity{
		"integrity.binary /usr/sbin/sshd":                                   finding.High,
		"repos.unsigned http://repo.example.com/":                           finding.High,
		"repos.third_party http://repo.example.com/":                        finding.Low,
		"repos.third_party https://ppa.launchpadcontent.net/foo/bar/ubuntu": finding.Low,
	}
	for k, sev := range want {
		if f, ok := got[k]; !ok || f.Severity != sev {
			t.Errorf("%s: got %+v", k, f)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected findings: %v", got)
	}
	if len(rep.Errors) > 0 {
		t.Errorf("errors: %v", rep.Errors)
	}
}
