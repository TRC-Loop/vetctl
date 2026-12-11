// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package disk

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

const scanOpenJSON = `{"devices":[
 {"name":"/dev/sda","info_name":"/dev/sda [SAT]","type":"sat","protocol":"ATA"},
 {"name":"/dev/nvme0","info_name":"/dev/nvme0","type":"nvme","protocol":"NVMe"},
 {"name":"/dev/sdb","type":"scsi","protocol":"SCSI"}]}`

const sdaJSON = `{"smartctl":{"exit_status":0},"device":{"name":"/dev/sda","type":"sat"},
 "model_name":"WDC WD40","serial_number":"WD-123","smart_status":{"passed":true},
 "ata_smart_attributes":{"table":[
  {"id":5,"name":"Reallocated_Sector_Ct","raw":{"value":4}},
  {"id":9,"name":"Power_On_Hours","raw":{"value":30000}},
  {"id":197,"name":"Current_Pending_Sector","raw":{"value":0}}]}}`

const nvmeJSON = `{"smartctl":{"exit_status":0},"device":{"name":"/dev/nvme0","type":"nvme"},
 "model_name":"Samsung 980","serial_number":"S6X","smart_status":{"passed":true},
 "nvme_smart_health_information_log":{"critical_warning":0,"available_spare":100,
  "available_spare_threshold":10,"percentage_used":91,"media_errors":0}}`

const sdbJSON = `{"smartctl":{"exit_status":2,"messages":[{"string":"/dev/sdb: Unknown USB bridge [0x152d:0x0578 (0x214)]\nPlease specify device type with the -d option.","severity":"error"}]},
 "device":{"name":"/dev/sdb","type":"scsi"}}`

const mdstat = `Personalities : [raid1]
md0 : active raid1 sdb1[1](F) sda1[0]
      976630464 blocks super 1.2 [2/1] [U_]

md1 : active raid1 sdd1[1] sdc1[0]
      976630464 blocks super 1.2 [2/2] [UU]
      [=>...................]  resync =  8.5% (83178496/976630464) finish=78.0min speed=190626K/sec

unused devices: <none>
`

func newEnv(t *testing.T, run *sysx.FakeRunner, prev *report.Report) *scan.Env {
	t.Helper()
	root := t.TempDir()
	write := func(p, data string) {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/proc/mounts", "/dev/sda1 / ext4 rw,relatime 0 0\nproc /proc proc rw 0 0\n/dev/sda2 /data ext4 rw 0 0\n/dev/sdc1 /pool btrfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n")
	write("/proc/mdstat", mdstat)
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.Local)
	return &scan.Env{
		Config:   config.Default(),
		Host:     host.Info{Hostname: "web1", Virtualization: "none", OS: host.OS{Family: host.FamilyDebian}},
		FS:       sysx.FS{Root: root},
		Run:      run,
		Previous: prev,
		History:  func(int) []*report.Report { return nil },
		Now:      func() time.Time { return now },
	}
}

func runModule(t *testing.T, env *scan.Env) *report.Report {
	t.Helper()
	eng := &scan.Engine{Modules: []scan.Module{New()}}
	return eng.Run(context.Background(), env)
}

func titles(r *report.Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(f.Severity.Upper() + " " + f.Title + "\n")
	}
	return b.String()
}

func TestDisk(t *testing.T) {
	old := statfs
	defer func() { statfs = old }()
	statfs = func(p string) (fsStat, error) {
		switch {
		case strings.HasSuffix(p, "/data"):
			return fsStat{Blocks: 1000, Bfree: 50, Bavail: 40, Files: 100, Ffree: 5, Bsize: 4096}, nil
		case strings.HasSuffix(p, "/pool"):
			return fsStat{Blocks: 1000, Bfree: 150, Bavail: 150, Files: 100, Ffree: 90, Bsize: 4096}, nil
		}
		return fsStat{Blocks: 1000, Bfree: 600, Bavail: 550, Files: 100, Ffree: 90, Bsize: 4096}, nil
	}
	run := sysx.NewFake().
		Set("smartctl --scan-open -j", scanOpenJSON).
		Set("smartctl -a -j -d sat /dev/sda", sdaJSON).
		Set("smartctl -a -j -d nvme /dev/nvme0", nvmeJSON).
		SetResult("smartctl -a -j -d scsi /dev/sdb", sysx.Result{Stdout: []byte(sdbJSON), ExitCode: 2}).
		Set("zpool list -H -o name,health", "tank\tDEGRADED\nbackup\tONLINE\n").
		Set("zpool status -x", "pool: tank\n state: DEGRADED\n").
		Set("zpool status tank", "  pool: tank\n  scan: scrub repaired 0B in 00:01:02 with 3 errors on Sun Dec  8 00:25:03 2026\n").
		Set("zpool status backup", "  pool: backup\n  scan: scrub repaired 0B in 00:01:02 with 0 errors on Sun Sep  1 00:25:03 2026\n").
		Set("btrfs device stats /pool", "[/dev/sdc1].write_io_errs    0\n[/dev/sdc1].corruption_errs  2\n")

	prev := &report.Report{Schema: 1, ID: "prev"}
	prev.SetState("disk.smart", smartState{"WD-123": {"5": 1}})
	env := newEnv(t, run, prev)
	rep := runModule(t, env)
	got := titles(rep)

	for _, want := range []string{
		"HIGH /dev/sda: 4 reallocated sectors (Reallocated_Sector_Ct)",
		"HIGH /dev/sda: Reallocated_Sector_Ct increased from 1 to 4",
		"HIGH /dev/nvme0: NVMe wear at 91% of rated endurance",
		"LOW /dev/sdb: S.M.A.R.T. not readable (USB bridge)",
		"CRITICAL /dev/md0: RAID array degraded [U_]",
		"CRITICAL ZFS pool tank is DEGRADED",
		"HIGH ZFS pool tank: last scrub found 3 errors",
		"LOW ZFS pool backup: last scrub 101 days ago",
		"HIGH btrfs /pool: device errors reported",
		"HIGH /data is 96% full",
		"MEDIUM /pool is 85% full",
		"MEDIUM /data: 95% of inodes used",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	var passed []string
	for _, p := range rep.Passed {
		passed = append(passed, p.Title)
	}
	ps := strings.Join(passed, "\n")
	for _, want := range []string{"/dev/md1 (raid1) healthy [UU]", "/ 43% used", "ZFS pool backup online"} {
		if !strings.Contains(ps, want) {
			t.Errorf("missing pass %q in:\n%s", want, ps)
		}
	}
	var st smartState
	if !rep.GetState("disk.smart", &st) || st["WD-123"]["5"] != 4 || st["S6X"]["percentage_used"] != 91 {
		t.Errorf("state = %+v", st)
	}
	if len(rep.Errors) != 0 {
		t.Errorf("errors: %+v", rep.Errors)
	}
}

func TestSMARTSkippedInVM(t *testing.T) {
	run := sysx.NewFake().Set("smartctl --scan-open -j", scanOpenJSON)
	env := newEnv(t, run, nil)
	env.Host.Virtualization = "kvm"
	old := statfs
	defer func() { statfs = old }()
	statfs = func(string) (fsStat, error) { return fsStat{}, nil }
	rep := runModule(t, env)
	for _, c := range run.Calls {
		if strings.HasPrefix(c, "smartctl") {
			t.Errorf("smartctl called in VM: %s", c)
		}
	}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Check, "smart") {
			t.Errorf("smart finding in VM: %s", f.Title)
		}
	}
}

func TestSMARTFailed(t *testing.T) {
	failed := `{"smartctl":{"exit_status":8},"serial_number":"X1","smart_status":{"passed":false}}`
	run := sysx.NewFake().
		Set("smartctl --scan-open -j", `{"devices":[{"name":"/dev/sda","type":"sat"}]}`).
		SetResult("smartctl -a -j -d sat /dev/sda", sysx.Result{Stdout: []byte(failed), ExitCode: 8})
	env := newEnv(t, run, nil)
	old := statfs
	defer func() { statfs = old }()
	statfs = func(string) (fsStat, error) { return fsStat{}, nil }
	rep := runModule(t, env)
	if !strings.Contains(titles(rep), "CRITICAL /dev/sda: S.M.A.R.T. overall health FAILED") {
		t.Errorf("got:\n%s", titles(rep))
	}
	if rep.Findings[0].Severity != finding.Critical {
		t.Error("not critical")
	}
}

func TestParseMdstat(t *testing.T) {
	arrs := parseMdstat(mdstat)
	if len(arrs) != 2 {
		t.Fatalf("got %d arrays", len(arrs))
	}
	if arrs[0].Up != 1 || arrs[0].Map != "U_" || len(arrs[0].Failed) != 1 || arrs[0].Level != "raid1" {
		t.Errorf("md0 = %+v", arrs[0])
	}
	if arrs[1].Progress != "resync 8.5%" {
		t.Errorf("md1 progress = %q", arrs[1].Progress)
	}
}
