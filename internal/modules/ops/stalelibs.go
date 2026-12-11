// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package ops

import (
	"bufio"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

var soRe = regexp.MustCompile(`\.so(\.\d+)*$`)

// deletedLibs returns deleted shared libraries mapped in /proc/PID/maps content.
func deletedLibs(maps string) []string {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(maps))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasSuffix(line, " (deleted)") {
			continue
		}
		f := strings.Fields(strings.TrimSuffix(line, " (deleted)"))
		if len(f) < 6 {
			continue
		}
		p := strings.Join(f[5:], " ")
		if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "/dev/") || strings.HasPrefix(p, "/memfd:") ||
			strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/run/") || strings.HasPrefix(p, "/var/tmp/") {
			continue
		}
		if !soRe.MatchString(p) {
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// unitFromCgroup returns the systemd service unit from /proc/PID/cgroup
// content, or "" for user sessions and containers.
func unitFromCgroup(cg string) (unit string, container bool) {
	for line := range strings.SplitSeq(cg, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		p := parts[2]
		if strings.Contains(p, "docker") || strings.Contains(p, "containerd") || strings.Contains(p, "libpod") || strings.Contains(p, "crio-") || strings.Contains(p, "kubepods") {
			return "", true
		}
		if parts[0] != "0" && !strings.Contains(parts[1], "name=systemd") {
			continue
		}
		for _, seg := range strings.Split(p, "/") {
			if strings.HasSuffix(seg, ".service") && !strings.HasPrefix(seg, "user@") {
				unit = seg
			}
		}
		if unit != "" {
			return unit, false
		}
	}
	return "", false
}

type staleGroup struct {
	key  string // unit or "comm"
	unit string
	pids []int
	libs []string
}

func checkStaleLibs(env *scan.Env, r *scan.Reporter) {
	entries, err := env.FS.ReadDir("/proc")
	if err != nil {
		return
	}
	groups := map[string]*staleGroup{}
	readable := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := "/proc/" + e.Name()
		cg, _ := env.FS.ReadFile(dir + "/cgroup")
		unit, inContainer := unitFromCgroup(string(cg))
		if inContainer {
			continue
		}
		maps, err := env.FS.ReadFile(dir + "/maps")
		if err != nil {
			continue
		}
		readable++
		libs := deletedLibs(string(maps))
		if exe, err := env.FS.Readlink(dir + "/exe"); err == nil && strings.HasSuffix(exe, " (deleted)") {
			exe = strings.TrimSuffix(exe, " (deleted)")
			if !strings.HasPrefix(exe, "/tmp/") && !strings.HasPrefix(exe, "/dev/shm/") && !strings.HasPrefix(exe, "/memfd:") {
				libs = append(libs, exe)
			}
		}
		if len(libs) == 0 {
			continue
		}
		key := unit
		if key == "" {
			comm, _ := env.FS.ReadString(dir + "/comm")
			if comm == "" {
				comm = "pid " + e.Name()
			}
			key = comm
		}
		if pid == 1 {
			key, unit = "init", ""
		}
		g := groups[key]
		if g == nil {
			g = &staleGroup{key: key, unit: unit}
			groups[key] = g
		}
		g.pids = append(g.pids, pid)
		for _, l := range libs {
			if !contains(g.libs, l) {
				g.libs = append(g.libs, l)
			}
		}
	}
	if readable == 0 {
		return
	}
	r.AddTotal(1)
	if len(groups) == 0 {
		r.Pass("restart.stale_libs", "no processes use deleted libraries")
		return
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := groups[k]
		sort.Strings(g.libs)
		var names []string
		for _, l := range g.libs {
			names = append(names, path.Base(l))
		}
		shown := names
		if len(shown) > 5 {
			shown = append(append([]string{}, shown[:5]...), fmt.Sprintf("%d more", len(names)-5))
		}
		fix := &finding.Fix{}
		switch {
		case g.key == "init":
			fix.Commands = []string{"systemctl daemon-reexec"}
			fix.Note = "PID 1 uses old libraries; re-executing systemd (or a reboot) loads the new ones."
		case g.unit != "":
			fix.Commands = []string{"systemctl restart " + g.unit}
		default:
			fix.Note = fmt.Sprintf("Restart the %s process(es) (PID %s), or log out and back in for session processes.", g.key, joinInts(g.pids))
		}
		r.Find(finding.Finding{
			Check: "restart.stale_libs", Subject: g.key, Severity: finding.Medium,
			Title:  fmt.Sprintf("%s still uses deleted libraries (%s)", g.key, strings.Join(shown, ", ")),
			Detail: "These files were replaced by an update, but the running process still has the old copies loaded, so security fixes are not active until it restarts.",
			Evidence: map[string]any{
				"pids":      g.pids,
				"libraries": g.libs,
			},
			Fix: fix,
		})
	}
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}
