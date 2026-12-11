// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package disk

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/fswalk"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// fsStat is the subset of statfs vetctl needs.
type fsStat struct {
	Blocks, Bfree, Bavail uint64
	Files, Ffree          uint64
	Bsize                 uint64
}

// statfs is replaceable in tests.
var statfs = platformStatfs

var pseudoFS = []string{
	"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "overlay",
	"squashfs", "securityfs", "pstore", "bpf", "tracefs", "debugfs", "configfs",
	"fusectl", "mqueue", "hugetlbfs", "autofs", "rpc_pipefs", "nsfs", "binfmt_misc",
	"efivarfs", "ramfs", "selinuxfs", "iso9660", "nfs", "nfs4", "cifs", "smb3", "fuse.*",
	"devfs", "zfs_snapshot", "rootfs", "shm", "none",
}

func isPseudo(fstype string) bool {
	for _, p := range pseudoFS {
		if ok, _ := path.Match(p, fstype); ok {
			return true
		}
	}
	return false
}

func checkFill(env *scan.Env, r *scan.Reporter, mounts []fswalk.Mount) {
	cfg := env.Config.Disk
	seenDev := map[string]bool{}
	for _, m := range mounts {
		if isPseudo(m.FSType) || slices.Contains(cfg.IgnoreMounts, m.Point) {
			continue
		}
		if strings.HasPrefix(m.Point, "/snap/") || strings.HasPrefix(m.Point, "/var/lib/docker/") || strings.HasPrefix(m.Point, "/run/") {
			continue
		}
		if slices.Contains(m.Options, "ro") && m.FSType != "zfs" && m.FSType != "btrfs" {
			continue
		}
		// Bind mounts and btrfs subvolumes share a device: check once.
		if seenDev[m.Device] && m.Device != "" && !strings.HasPrefix(m.Device, "/dev/mapper") {
			continue
		}
		seenDev[m.Device] = true
		st, err := statfs(env.FS.Path(m.Point))
		if err != nil || st.Blocks == 0 {
			continue
		}
		r.AddTotal(1)
		used := st.Blocks - st.Bfree
		denom := used + st.Bavail
		if denom == 0 {
			continue
		}
		pct := int((used*100 + denom - 1) / denom) // round up like df
		freeBytes := st.Bavail * st.Bsize
		ev := map[string]any{"used_percent": pct, "free_bytes": freeBytes, "fstype": m.FSType, "device": m.Device}
		fix := &finding.Fix{
			Commands: []string{
				fmt.Sprintf("du -xh --max-depth=2 %s 2>/dev/null | sort -h | tail -20", m.Point),
			},
			Note: "Common space hogs: old logs (journalctl --vacuum-size=500M), package caches, Docker images (docker system df), old backups.",
		}
		switch {
		case pct >= cfg.FillCrit:
			r.Find(finding.Finding{
				Check: "fs.fill", Subject: m.Point, Severity: finding.High,
				Title:    fmt.Sprintf("%s is %d%% full (%s free)", m.Point, pct, humanBytes(freeBytes)),
				Evidence: ev, Fix: fix,
			})
		case pct >= cfg.FillWarn:
			r.Find(finding.Finding{
				Check: "fs.fill", Subject: m.Point, Severity: finding.Medium,
				Title:    fmt.Sprintf("%s is %d%% full (%s free)", m.Point, pct, humanBytes(freeBytes)),
				Evidence: ev, Fix: fix,
			})
		default:
			r.Pass("fs.fill", fmt.Sprintf("%s %d%% used", m.Point, pct))
		}
		if st.Files > 0 && cfg.InodeWarn > 0 {
			ipct := int((st.Files - st.Ffree) * 100 / st.Files)
			if ipct >= cfg.InodeWarn {
				r.Find(finding.Finding{
					Check: "fs.inodes", Subject: m.Point, Severity: finding.Medium,
					Title:    fmt.Sprintf("%s: %d%% of inodes used", m.Point, ipct),
					Detail:   "Running out of inodes prevents new files even when space is free. Usually many small files (caches, mail queues, sessions) are the cause.",
					Evidence: map[string]any{"inodes": st.Files, "free_inodes": st.Ffree},
					Fix: &finding.Fix{Commands: []string{
						fmt.Sprintf("find %s -xdev -type f | cut -d/ -f2-4 | sort | uniq -c | sort -n | tail -20", m.Point),
					}},
				})
			}
		}
	}
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
