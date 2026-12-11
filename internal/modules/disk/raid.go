// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package disk

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/fswalk"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// mdArray is one md device from /proc/mdstat.
type mdArray struct {
	Name     string
	Level    string
	State    string // active, inactive
	Total    int
	Up       int
	Map      string // e.g. "UU_"
	Progress string // resync/recovery/check line, if any
	Failed   []string
}

var (
	mdHeadRe   = regexp.MustCompile(`^(md\S+)\s*:\s*(\S+)\s*(\S*)\s*(.*)$`)
	mdStatusRe = regexp.MustCompile(`\[(\d+)/(\d+)\]\s*\[([U_]+)\]`)
	mdProgRe   = regexp.MustCompile(`(resync|recovery|reshape|check)\s*=\s*([\d.]+%)`)
)

// parseMdstat parses /proc/mdstat.
func parseMdstat(data string) []mdArray {
	var out []mdArray
	var cur *mdArray
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if m := mdHeadRe.FindStringSubmatch(line); m != nil && strings.HasPrefix(line, "md") {
			out = append(out, mdArray{Name: m[1], State: m[2]})
			cur = &out[len(out)-1]
			rest := strings.Fields(m[3] + " " + m[4])
			if len(rest) > 0 && strings.HasPrefix(rest[0], "raid") || len(rest) > 0 && rest[0] == "linear" {
				cur.Level = rest[0]
				rest = rest[1:]
			}
			for _, dev := range rest {
				if strings.HasSuffix(dev, "(F)") {
					cur.Failed = append(cur.Failed, strings.SplitN(dev, "[", 2)[0])
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if m := mdStatusRe.FindStringSubmatch(line); m != nil {
			cur.Total, _ = strconv.Atoi(m[1])
			cur.Up, _ = strconv.Atoi(m[2])
			cur.Map = m[3]
		}
		if m := mdProgRe.FindStringSubmatch(line); m != nil {
			cur.Progress = m[1] + " " + m[2]
		}
		if strings.TrimSpace(line) == "" {
			cur = nil
		}
	}
	return out
}

func checkMdstat(env *scan.Env, r *scan.Reporter) {
	data, err := env.FS.ReadFile("/proc/mdstat")
	if err != nil {
		return
	}
	for _, a := range parseMdstat(string(data)) {
		r.AddTotal(1)
		dev := "/dev/" + a.Name
		degraded := (a.Total > 0 && a.Up < a.Total) || strings.Contains(a.Map, "_") || len(a.Failed) > 0
		if a.Progress != "" {
			r.Info("%s: %s", dev, a.Progress)
		}
		switch {
		case degraded:
			detail := fmt.Sprintf("%s (%s) has %d of %d devices working [%s].", dev, a.Level, a.Up, a.Total, a.Map)
			if len(a.Failed) > 0 {
				detail += " Failed: " + strings.Join(a.Failed, ", ") + "."
			}
			r.Find(finding.Finding{
				Check: "raid.md_degraded", Subject: a.Name, Severity: finding.Critical,
				Title:    fmt.Sprintf("%s: RAID array degraded [%s]", dev, a.Map),
				Detail:   detail + " One more disk failure may lose data.",
				Evidence: map[string]any{"level": a.Level, "devices": a.Total, "up": a.Up, "map": a.Map},
				Fix: &finding.Fix{Commands: []string{
					"mdadm --detail " + dev,
					"mdadm --manage " + dev + " --add /dev/<replacement-partition>",
				}},
			})
		case a.State == "inactive":
			r.Find(finding.Finding{
				Check: "raid.md_inactive", Subject: a.Name, Severity: finding.High,
				Title: dev + ": RAID array inactive",
				Fix:   &finding.Fix{Commands: []string{"mdadm --detail " + dev}},
			})
		default:
			r.Pass("raid.md", fmt.Sprintf("%s (%s) healthy [%s]", dev, a.Level, a.Map))
		}
	}
}

var (
	scrubErrRe  = regexp.MustCompile(`with (\d+) errors? on (.+)$`)
	scrubDateRe = regexp.MustCompile(`(?:on|since) ((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) .+)$`)
)

func checkZFS(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	if _, ok := env.Run.LookPath("zpool"); !ok {
		return
	}
	res, err := env.Run.Run(ctx, "zpool", "list", "-H", "-o", "name,health")
	if err != nil || res.ExitCode != 0 {
		if err == nil {
			err = fmt.Errorf("%s", strings.TrimSpace(string(res.Stderr)))
		}
		r.Error(fmt.Errorf("zpool list: %w", err))
		return
	}
	statusX := ""
	if res, err := env.Run.Run(ctx, "zpool", "status", "-x"); err == nil {
		statusX = strings.TrimSpace(string(res.Stdout))
	}
	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(res.Stdout)), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		pool, health := f[0], f[1]
		r.AddTotal(1)
		if health != "ONLINE" {
			r.Find(finding.Finding{
				Check: "zfs.health", Subject: pool, Severity: finding.Critical,
				Title:    fmt.Sprintf("ZFS pool %s is %s", pool, health),
				Detail:   statusX,
				Evidence: map[string]any{"health": health},
				Fix:      &finding.Fix{Commands: []string{"zpool status -v " + pool}},
			})
		} else {
			r.Pass("zfs.health", "ZFS pool "+pool+" online")
		}
		st, err := env.Run.Run(ctx, "zpool", "status", pool)
		if err != nil {
			continue
		}
		checkScrub(r, pool, string(st.Stdout), now)
	}
}

// checkScrub reads the "scan:" line of `zpool status <pool>`.
func checkScrub(r *scan.Reporter, pool, status string, now time.Time) {
	var scanLine string
	for line := range strings.SplitSeq(status, "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "scan:") {
			scanLine = strings.TrimSpace(strings.TrimPrefix(t, "scan:"))
		}
	}
	if scanLine == "" {
		return
	}
	r.AddTotal(1)
	if strings.Contains(scanLine, "none requested") {
		r.Find(finding.Finding{
			Check: "zfs.scrub_age", Subject: pool, Severity: finding.Low,
			Title: fmt.Sprintf("ZFS pool %s has never been scrubbed", pool),
			Fix:   &finding.Fix{Commands: []string{"zpool scrub " + pool}, Note: "Schedule a monthly scrub, e.g. with the zfs-scrub-monthly@" + pool + ".timer unit."},
		})
		return
	}
	if strings.Contains(scanLine, "in progress") {
		r.Pass("zfs.scrub", "ZFS pool "+pool+" scrub in progress")
		return
	}
	if m := scrubErrRe.FindStringSubmatch(scanLine); m != nil {
		if n, _ := strconv.Atoi(m[1]); n > 0 {
			r.Find(finding.Finding{
				Check: "zfs.scrub_errors", Subject: pool, Severity: finding.High,
				Title:    fmt.Sprintf("ZFS pool %s: last scrub found %d errors", pool, n),
				Evidence: map[string]any{"scan": scanLine},
				Fix:      &finding.Fix{Commands: []string{"zpool status -v " + pool}},
			})
			return
		}
	}
	if m := scrubDateRe.FindStringSubmatch(scanLine); m != nil {
		if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.Join(strings.Fields(m[1]), " "), time.Local); err == nil {
			if age := now.Sub(t); age > 35*24*time.Hour {
				r.Find(finding.Finding{
					Check: "zfs.scrub_age", Subject: pool, Severity: finding.Low,
					Title:    fmt.Sprintf("ZFS pool %s: last scrub %d days ago", pool, int(age.Hours()/24)),
					Evidence: map[string]any{"scan": scanLine},
					Fix:      &finding.Fix{Commands: []string{"zpool scrub " + pool}},
				})
				return
			}
		}
	}
	r.Pass("zfs.scrub", "ZFS pool "+pool+" scrubbed recently without errors")
}

func checkBtrfs(ctx context.Context, env *scan.Env, r *scan.Reporter, mounts []fswalk.Mount) {
	seen := map[string]bool{}
	var targets []fswalk.Mount
	for _, m := range mounts {
		if m.FSType == "btrfs" && !seen[m.Device] {
			seen[m.Device] = true
			targets = append(targets, m)
		}
	}
	if len(targets) == 0 {
		return
	}
	if _, ok := env.Run.LookPath("btrfs"); !ok {
		r.Debug("btrfs filesystems found but the btrfs tool is not installed")
		return
	}
	for _, m := range targets {
		r.AddTotal(1)
		res, err := env.Run.Run(ctx, "btrfs", "device", "stats", m.Point)
		if err != nil {
			r.Error(fmt.Errorf("btrfs device stats %s: %w", m.Point, err))
			continue
		}
		errs := map[string]int64{}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			n, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || n == 0 {
				continue
			}
			errs[f[0]] = n
		}
		if len(errs) == 0 {
			r.Pass("btrfs.stats", "btrfs "+m.Point+" has no device errors")
			continue
		}
		ev := map[string]any{}
		var parts []string
		for k, v := range errs {
			ev[k] = v
			parts = append(parts, fmt.Sprintf("%s %d", k, v))
		}
		r.Find(finding.Finding{
			Check: "btrfs.errors", Subject: m.Device, Severity: finding.High,
			Title:    fmt.Sprintf("btrfs %s: device errors reported", m.Point),
			Detail:   strings.Join(parts, "\n"),
			Evidence: ev,
			Fix: &finding.Fix{
				Commands: []string{"btrfs device stats " + m.Point, "btrfs scrub start -B " + m.Point},
				Note:     "After investigating, reset counters with: btrfs device stats -z " + m.Point,
			},
		})
	}
}
