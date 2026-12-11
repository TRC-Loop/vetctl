// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Local, because borg prints local times without a zone.
var testNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.Local)

type fixture struct {
	t    *testing.T
	root string
}

func (f fixture) write(p, data string) {
	full := filepath.Join(f.root, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f fixture) mkdir(p string) { os.MkdirAll(filepath.Join(f.root, p), 0o755) }

func (f fixture) symlink(target, p string) {
	full := filepath.Join(f.root, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.Symlink(target, full); err != nil {
		f.t.Fatal(err)
	}
}

func run(t *testing.T, cfg *config.Config, root string, fake *sysx.FakeRunner, h host.Info) *report.Report {
	t.Helper()
	env := &scan.Env{
		Config: cfg, Host: h, FS: sysx.FS{Root: root}, Run: fake,
		Now: func() time.Time { return testNow },
	}
	return (&scan.Engine{Modules: []scan.Module{New()}}).Run(context.Background(), env)
}

func titles(r *report.Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(f.Severity.Upper() + " " + f.Title + "\n")
	}
	for _, e := range r.Errors {
		b.WriteString("ERROR " + e.Message + "\n")
	}
	return b.String()
}

func TestOps(t *testing.T) {
	f := fixture{t, t.TempDir()}
	f.write("/run/reboot-required", "*** System restart required ***\n")
	f.write("/run/reboot-required.pkgs", "linux-image-6.8.0-50-generic\nlibc6\nlibc6\n")

	// nginx (systemd service) maps a deleted libssl; a container process is ignored.
	f.write("/proc/100/maps", "7f00-7f10 r-xp 00000000 08:01 1234 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n7f10-7f20 r--p 00000000 08:01 99 /usr/lib/locale/C.utf8/LC_CTYPE\n7f20-7f30 rw-s 00000000 00:05 3 /memfd:pulseaudio (deleted)\n")
	f.write("/proc/100/cgroup", "0::/system.slice/nginx.service\n")
	f.write("/proc/100/comm", "nginx\n")
	f.symlink("/usr/sbin/nginx", "/proc/100/exe")
	f.write("/proc/101/maps", "7f00-7f10 r-xp 00000000 08:01 1234 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n")
	f.write("/proc/101/cgroup", "0::/system.slice/nginx.service\n")
	f.write("/proc/200/maps", "7f00-7f10 r-xp 00000000 08:01 1 /usr/lib/libz.so.1.3 (deleted)\n")
	f.write("/proc/200/cgroup", "0::/system.slice/docker-abc.scope\n")
	f.write("/proc/300/maps", "7f00-7f10 r-xp 00000000 08:01 1 /usr/lib/libc.so.6\n")
	f.write("/proc/300/cgroup", "0::/user.slice/user-1000.slice/session-3.scope\n")

	cfg := config.Default()
	cfg.Backup.Restic = []config.BackupRepo{
		{Name: "offsite", Repository: "s3:example/bucket", PasswordFile: "/etc/restic.pw"},
		{Name: "empty", Repository: "/srv/empty"},
	}
	cfg.Backup.Borg = []config.BackupRepo{{Repository: "/srv/borg", MaxAge: config.D(48 * time.Hour)}}
	fake := sysx.NewFake().
		Set("restic snapshots --json --latest 1 --no-lock", `[{"time":"2026-12-09T03:00:00Z","short_id":"ab12"}]`).
		Set("borg list --last 1 --json /srv/borg", `{"archives":[{"name":"x","time":"2026-12-10T22:00:00.000000"}]}`)

	rep := run(t, cfg, f.root, fake, host.Info{Kernel: "6.8.0-50-generic", OS: host.OS{Family: host.FamilyDebian}})
	got := titles(rep)
	for _, want := range []string{
		"HIGH restic backup offsite is 2d old (max 26h)",
		"MEDIUM Reboot required to finish updates",
		"MEDIUM nginx.service still uses deleted libraries (libssl.so.3)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "libz") || strings.Contains(got, "memfd") || strings.Contains(got, "LC_CTYPE") {
		t.Errorf("unexpected stale lib:\n%s", got)
	}
	var nginx *string
	for _, fd := range rep.Findings {
		if fd.Check == "restart.stale_libs" {
			s := strings.Join(fd.Fix.Commands, " ")
			nginx = &s
			if pids := fd.Evidence["pids"].([]int); len(pids) != 2 {
				t.Errorf("pids = %v", pids)
			}
		}
	}
	if nginx == nil || *nginx != "systemctl restart nginx.service" {
		t.Errorf("fix = %v", nginx)
	}
	passed := ""
	for _, p := range rep.Passed {
		passed += p.Title + "\n"
	}
	if !strings.Contains(passed, "borg backup /srv/borg is 14h old") {
		t.Errorf("passed:\n%s", passed)
	}
}

func TestBackupEmptyAndError(t *testing.T) {
	cfg := config.Default()
	cfg.Backup.Restic = []config.BackupRepo{{Name: "empty", Repository: "/srv/empty"}}
	cfg.Backup.Borg = []config.BackupRepo{{Name: "broken", Repository: "/srv/borg"}}
	fake := sysx.NewFake().
		Set("restic snapshots --json --latest 1 --no-lock", `[]`).
		SetResult("borg list --last 1 --json /srv/borg", sysx.Result{ExitCode: 2, Stderr: []byte("Repository /srv/borg does not exist.\n")})
	rep := run(t, cfg, t.TempDir(), fake, host.Info{})
	got := titles(rep)
	if !strings.Contains(got, "CRITICAL restic backup empty has no snapshots") {
		t.Errorf("got:\n%s", got)
	}
	if !strings.Contains(got, "ERROR borg repository broken: Repository /srv/borg does not exist.") {
		t.Errorf("got:\n%s", got)
	}
}

func TestKernel(t *testing.T) {
	f := fixture{t, t.TempDir()}
	f.mkdir("/lib/modules/6.8.0-49-generic")
	f.mkdir("/lib/modules/6.8.0-51-generic")
	rep := run(t, config.Default(), f.root, sysx.NewFake(), host.Info{Kernel: "6.8.0-49-generic"})
	if got := titles(rep); !strings.Contains(got, "MEDIUM Running kernel 6.8.0-49-generic, newer 6.8.0-51-generic installed") {
		t.Errorf("got:\n%s", got)
	}

	g := fixture{t, t.TempDir()}
	g.mkdir("/usr/lib/modules/6.12.4-arch1-1")
	rep = run(t, config.Default(), g.root, sysx.NewFake(), host.Info{Kernel: "6.12.3-arch1-1"})
	if got := titles(rep); !strings.Contains(got, "newer 6.12.4-arch1-1 installed") {
		t.Errorf("got:\n%s", got)
	}

	h := fixture{t, t.TempDir()}
	h.mkdir("/lib/modules/6.8.0-51-generic")
	rep = run(t, config.Default(), h.root, sysx.NewFake(), host.Info{Kernel: "6.8.0-51-generic"})
	if len(rep.Findings) != 0 {
		t.Errorf("unexpected: %s", titles(rep))
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"6.8.0-51-generic", "6.8.0-49-generic", 1},
		{"5.15.0-100", "5.15.0-99", 1},
		{"6.1.0", "6.1.0", 0},
		{"6.10.1", "6.9.12", 1},
		{"6.1.0-rc1", "6.1.0-1", -1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestUnitFromCgroup(t *testing.T) {
	if u, c := unitFromCgroup("0::/system.slice/ssh.service\n"); u != "ssh.service" || c {
		t.Errorf("got %q %v", u, c)
	}
	if u, _ := unitFromCgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n"); u != "" {
		t.Errorf("user session got %q", u)
	}
	if _, c := unitFromCgroup("0::/system.slice/docker-0123.scope\n"); !c {
		t.Error("container not detected")
	}
	if u, _ := unitFromCgroup("12:pids:/system.slice/cron.service\n1:name=systemd:/system.slice/cron.service\n"); u != "cron.service" {
		t.Errorf("v1 got %q", u)
	}
}
