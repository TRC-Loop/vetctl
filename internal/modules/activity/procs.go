// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package activity

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/canary"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/procfs"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

var systemPrefixes = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/"}

func procDesc(p *procfs.Process) string {
	s := fmt.Sprintf("PID %d (%s)", p.PID, p.Comm)
	if p.Container != "" {
		s += " in container " + p.Container[:12]
	}
	return s
}

func cmdline(p *procfs.Process) string {
	c := strings.Join(p.Cmdline, " ")
	if len(c) > 200 {
		c = c[:200] + "..."
	}
	return c
}

// checkProcesses flags processes running from temporary directories, with
// a deleted executable outside the package manager, or disguised as kernel threads.
func checkProcesses(ctx context.Context, env *scan.Env, r *scan.Reporter, snap *procfs.Snapshot) {
	dirs := env.Config.Behaviour.SuspiciousDirs
	var owners *inventory.Owners
	r.AddTotal(1)
	found := 0
	for i := range snap.Processes {
		p := &snap.Processes[i]
		if p.Exe == "" {
			continue // kernel thread or unreadable
		}
		tempDir := ""
		if i := slices.IndexFunc(dirs, func(d string) bool { return under(p.Exe, d) }); i >= 0 {
			tempDir = dirs[i]
		}
		subject := p.Exe
		switch {
		case tempDir != "":
			found++
			r.Find(finding.Finding{
				Check: "process.temp_dir", Subject: subject, Severity: finding.High,
				Title:  fmt.Sprintf("process running from %s: %s", tempDir, p.Exe),
				Detail: fmt.Sprintf("%s runs %s from a world-writable temporary directory. Legitimate software is rarely started from there; droppers and miners usually are.\nCommand line: %s", procDesc(p), p.Exe, cmdline(p)),
				Fix: &finding.Fix{
					Note:     "Inspect the process and binary before killing it (keep a copy for analysis).",
					Commands: []string{fmt.Sprintf("ls -l /proc/%d/exe", p.PID), fmt.Sprintf("cp /proc/%d/exe /root/suspect-%d.bin", p.PID, p.PID), fmt.Sprintf("kill %d", p.PID)},
				},
				Evidence: map[string]any{"pid": p.PID, "uid": p.UID, "exe": p.Exe, "cmdline": cmdline(p)},
			})
		case p.ExeDeleted && p.Container == "":
			if slices.ContainsFunc(systemPrefixes, func(pre string) bool { return strings.HasPrefix(p.Exe, pre) }) {
				if owners == nil {
					owners, _ = inventory.FileOwners(ctx, env)
				}
				if _, owned := owners.Owner(p.Exe); owned || owners == nil || !owners.Complete || owners.Len() == 0 {
					continue // upgraded package binary; the ops module reports restarts
				}
			}
			found++
			r.Find(finding.Finding{
				Check: "process.deleted_exe", Subject: subject, Severity: finding.High,
				Title:  fmt.Sprintf("process running a deleted binary: %s", p.Exe),
				Detail: fmt.Sprintf("%s runs %s, which no longer exists on disk and does not belong to a package. Malware often deletes itself after starting.\nCommand line: %s", procDesc(p), p.Exe, cmdline(p)),
				Fix: &finding.Fix{
					Note:     "The binary can still be recovered from /proc while the process runs.",
					Commands: []string{fmt.Sprintf("cp /proc/%d/exe /root/suspect-%d.bin", p.PID, p.PID), fmt.Sprintf("kill %d", p.PID)},
				},
				Evidence: map[string]any{"pid": p.PID, "uid": p.UID, "exe": p.Exe},
			})
		case len(p.Cmdline) > 0 && strings.HasPrefix(p.Cmdline[0], "[") && strings.HasSuffix(p.Cmdline[0], "]"):
			found++
			r.Find(finding.Finding{
				Check: "process.fake_kthread", Subject: subject, Severity: finding.High,
				Title:    fmt.Sprintf("process disguised as kernel thread %s", p.Cmdline[0]),
				Detail:   fmt.Sprintf("%s calls itself %s, a kernel thread name, but runs the user space binary %s. Kernel threads have no executable; this is a common way to hide malware in ps output.", procDesc(p), p.Cmdline[0], p.Exe),
				Fix:      &finding.Fix{Commands: []string{fmt.Sprintf("ls -l /proc/%d/exe", p.PID), fmt.Sprintf("cat /proc/%d/environ | tr '\\0' '\\n'", p.PID)}},
				Evidence: map[string]any{"pid": p.PID, "exe": p.Exe, "argv0": p.Cmdline[0]},
			})
		}
	}
	if found == 0 {
		r.Pass("process.location", "no processes from temporary directories or deleted unpackaged binaries")
	}
}

var minerNames = []string{"xmrig", "xmr-stak", "minerd", "cpuminer", "ccminer", "cgminer", "bfgminer", "ethminer", "nbminer", "t-rex", "lolminer", "phoenixminer", "kdevtmpfsi", "kinsing", "sysrv"}
var minerArgs = []string{"stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "nicehash", "--donate-level", "pool.minexmr", "supportxmr", "nanopool.org", "moneroocean", "2miners.com", "f2pool"}

// MatchMiner returns why a process looks like a crypto miner, or "".
func MatchMiner(comm string, args []string) string {
	lc := strings.ToLower(comm)
	for _, n := range minerNames {
		if lc == n || strings.HasPrefix(lc, n) {
			return "process name " + comm
		}
	}
	joined := strings.ToLower(strings.Join(args, " "))
	if len(args) > 0 {
		base := strings.ToLower(args[0])
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		for _, n := range minerNames {
			if base == n || strings.HasPrefix(base, n) {
				return "program " + args[0]
			}
		}
	}
	for _, a := range minerArgs {
		if strings.Contains(joined, a) {
			return "argument " + a
		}
	}
	return ""
}

func checkMiners(ctx context.Context, env *scan.Env, r *scan.Reporter, snap *procfs.Snapshot) {
	cfg := env.Config.Behaviour
	r.AddTotal(1)
	found := 0
	flagged := map[int]bool{}
	for i := range snap.Processes {
		p := &snap.Processes[i]
		why := MatchMiner(p.Comm, p.Cmdline)
		if why == "" {
			continue
		}
		found++
		flagged[p.PID] = true
		r.Find(finding.Finding{
			Check: "miner.signature", Subject: p.Comm + " " + p.Exe, Severity: finding.Critical,
			Title:  fmt.Sprintf("crypto miner running: %s", p.Comm),
			Detail: fmt.Sprintf("%s looks like a cryptocurrency miner (%s).\nExecutable: %s\nCommand line: %s", procDesc(p), why, p.Exe, cmdline(p)),
			Fix: &finding.Fix{
				Note:     "Miners usually arrive through a compromised service or weak credentials. Kill it, then find how it got in and how it persists (cron, systemd, authorized_keys).",
				Commands: []string{fmt.Sprintf("kill -9 %d", p.PID), "crontab -l; ls -la /etc/cron.d", "systemctl list-units --type=service --state=running"},
			},
			Evidence: map[string]any{"pid": p.PID, "exe": p.Exe, "cmdline": cmdline(p), "reason": why},
		})
	}

	// Processes connected to typical mining pool ports, confirmed by CPU use.
	pool := map[int][]string{}
	for _, s := range snap.Established() {
		if !slices.Contains(cfg.MinerPorts, s.RemotePort) || s.RemoteIP.IsLoopback() || s.RemoteIP.IsPrivate() {
			continue
		}
		for _, pid := range s.PIDs {
			if !flagged[pid] {
				pool[pid] = append(pool[pid], fmt.Sprintf("%s:%d", s.RemoteIP, s.RemotePort))
			}
		}
	}
	if len(pool) > 0 {
		usage := sampleCPU(ctx, env, snap, pool, cfg.CPUSample.Duration)
		for pid, conns := range pool {
			p, ok := snap.Process(pid)
			if !ok || usage[pid] < cfg.MinerCPUPercent {
				continue
			}
			found++
			r.Find(finding.Finding{
				Check: "miner.behaviour", Subject: p.Comm + " " + p.Exe, Severity: finding.High,
				Title:    fmt.Sprintf("possible crypto miner: %s at %.0f%% CPU, connected to %s", p.Comm, usage[pid], conns[0]),
				Detail:   fmt.Sprintf("%s uses %.0f%% CPU and is connected to %s, a port typically used by mining pools.\nExecutable: %s\nCommand line: %s", procDesc(p), usage[pid], strings.Join(conns, ", "), p.Exe, cmdline(p)),
				Fix:      &finding.Fix{Commands: []string{fmt.Sprintf("ls -l /proc/%d/exe", pid), fmt.Sprintf("kill %d", pid)}},
				Evidence: map[string]any{"pid": pid, "cpu_percent": usage[pid], "connections": conns},
			})
		}
	}
	if found == 0 {
		r.Pass("miner", "no crypto miner signatures")
	}
}

// sampleCPU measures CPU use of the given processes over d, in percent of
// one core (USER_HZ is 100 on every Linux architecture vetctl supports).
func sampleCPU(ctx context.Context, env *scan.Env, snap *procfs.Snapshot, pids map[int][]string, d time.Duration) map[int]float64 {
	if d <= 0 {
		d = 2 * time.Second
	}
	start := map[int]uint64{}
	for pid := range pids {
		if p, err := procfs.ReadProcess(env.FS, pid); err == nil {
			start[pid] = p.CPUTicks
		}
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(d):
	}
	out := map[int]float64{}
	for pid, t0 := range start {
		p, err := procfs.ReadProcess(env.FS, pid)
		if err != nil || p.CPUTicks < t0 {
			continue
		}
		out[pid] = float64(p.CPUTicks-t0) / 100 / d.Seconds() * 100
	}
	return out
}

func checkBlocklist(ctx context.Context, env *scan.Env, r *scan.Reporter, snap *procfs.Snapshot) {
	conns := snap.Established()
	if len(conns) == 0 {
		return
	}
	fc := feeds.For(env, r)
	defer fc.ReportTo(nil)
	set, err := fc.Blocklist(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.Warn("IP blocklists unavailable: %v", err)
		return
	}
	if set == nil || set.Len() == 0 {
		r.Debug("IP blocklists are empty, skipping outbound check")
		return
	}
	r.AddTotal(1)
	found := 0
	seen := map[string]bool{}
	for _, s := range conns {
		ip := s.RemoteIP
		if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			continue
		}
		list, hit := set.Contains(ip)
		if !hit {
			continue
		}
		name := "unknown process"
		pid := 0
		if p, ok := snap.Owner(s); ok {
			name, pid = p.Comm, p.PID
		}
		key := ip.String() + " " + name
		if seen[key] {
			continue
		}
		seen[key] = true
		found++
		peer := ip.String() + ":" + strconv.Itoa(s.RemotePort)
		r.Find(finding.Finding{
			Check: "blocklist.connection", Subject: key, Severity: finding.Critical,
			Title:  fmt.Sprintf("connection to blocklisted IP %s by %s", peer, name),
			Detail: fmt.Sprintf("%s (PID %d) has an established connection to %s, which is listed in %s. Blocklisted addresses are botnet command and control servers, malware hosts and hijacked networks.", name, pid, peer, list),
			Fix: &finding.Fix{
				Note:     "Find out what the process is and why it talks to this address. Block the address while you investigate.",
				Commands: []string{fmt.Sprintf("ls -l /proc/%d/exe", pid), "ss -tnp dst " + ip.String(), "iptables -I OUTPUT -d " + ip.String() + " -j DROP"},
			},
			Evidence: map[string]any{"remote": peer, "list": list, "pid": pid, "process": name},
		})
	}
	if found == 0 {
		r.Pass("blocklist.connection", fmt.Sprintf("no connections to blocklisted IPs (%d checked)", len(conns)))
	}
}

func checkCanaries(env *scan.Env, r *scan.Reporter) {
	entries, err := canary.Load(env.Config.General.StateDir)
	if err != nil {
		r.Error(fmt.Errorf("canaries: %w", err))
		return
	}
	if len(entries) == 0 {
		r.Info("no canary files yet; create them with: sudo vetctl canary create")
		return
	}
	recorded := map[string]bool{}
	for _, e := range entries {
		recorded[e.Path] = true
	}
	for _, p := range env.Config.Behaviour.CanaryPaths {
		if !recorded[p] {
			r.Info("canary %s is configured but not created yet (run: sudo vetctl canary create)", p)
		}
	}
	results := canary.Check(env.FS, entries)
	r.AddTotal(len(results))
	for _, res := range results {
		if res.Status == canary.OK {
			r.Pass("canary", "canary untouched: "+res.Entry.Path)
			continue
		}
		sev := finding.Critical
		if res.Status == canary.Changed {
			sev = finding.High
		}
		r.Find(finding.Finding{
			Check: "canary." + string(res.Status), Subject: res.Entry.Path, Severity: sev,
			Title:  fmt.Sprintf("canary file %s: %s", res.Status, res.Entry.Path),
			Detail: fmt.Sprintf("The decoy file %s was %s (%s). Nothing legitimate should touch it, so someone may be looking for credentials on this host. Backup and indexing tools that read every file can also trigger this: exclude the canaries from them.", res.Entry.Path, res.Status, res.Detail),
			Fix: &finding.Fix{
				Note:     "Check who was logged in and which processes ran at that time. After investigating, recreate the canary.",
				Commands: []string{"last -n 20", "journalctl --since '-1 day' _COMM=sshd", "sudo vetctl canary create"},
			},
			Evidence: map[string]any{"status": string(res.Status), "detail": res.Detail},
		})
	}
}
