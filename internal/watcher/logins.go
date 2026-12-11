// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package watcher

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

var (
	reAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port \d+`)
	reFailed   = regexp.MustCompile(`Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+) port \d+`)
	reInvalid  = regexp.MustCompile(`Invalid user (\S*) from (\S+)`)
)

// loginTracker turns sshd log lines into findings.
type loginTracker struct {
	cfg      config.Logins
	from, to int
	failures map[string][]time.Time // by IP
}

func newLoginTracker(cfg config.Logins) *loginTracker {
	from, to, _ := config.ParseHours(cfg.OddHours)
	return &loginTracker{cfg: cfg, from: from, to: to, failures: map[string][]time.Time{}}
}

func (t *loginTracker) ignored(ip string) bool {
	for _, x := range t.cfg.IgnoreIPs {
		if x == ip {
			return true
		}
	}
	return false
}

// line handles one log message and returns findings to emit.
func (t *loginTracker) line(msg string, at time.Time) []finding.Finding {
	window := t.cfg.BurstWindow.Duration
	if window <= 0 {
		window = 5 * time.Minute
	}
	if m := reFailed.FindStringSubmatch(msg); m != nil {
		return t.failure(m[2], m[1], at, window)
	}
	if m := reInvalid.FindStringSubmatch(msg); m != nil && !strings.Contains(msg, "Failed") {
		return t.failure(m[2], m[1], at, window)
	}
	m := reAccepted.FindStringSubmatch(msg)
	if m == nil {
		return nil
	}
	method, user, ip := m[1], m[2], m[3]
	if t.ignored(ip) {
		return nil
	}
	var out []finding.Finding
	recent := t.recentFailures(ip, at, window)
	if recent >= max(t.cfg.FailedBurst, 1) {
		out = append(out, finding.Finding{
			Check: "login.brute_force_success", Subject: user + " " + ip, Severity: finding.Critical,
			Title:  fmt.Sprintf("login as %s from %s after %d failed attempts", user, ip, recent),
			Detail: fmt.Sprintf("%s logged in as %s via %s right after %d failed attempts from the same address within %s. A brute force attack may have succeeded.", ip, user, method, recent, window),
			Fix: &finding.Fix{
				Note:     "If this was not you, kill the session, lock the account and rotate its credentials.",
				Commands: []string{"who -a", "pkill -KILL -u " + user, "passwd -l " + user},
			},
		})
	}
	if user == "root" {
		out = append(out, finding.Finding{
			Check: "login.root", Subject: ip, Severity: finding.High,
			Title:  fmt.Sprintf("root logged in via SSH from %s", ip),
			Detail: fmt.Sprintf("root logged in from %s using %s at %s. Direct root logins make every session fully privileged and hide who did what.", ip, method, at.Format(time.RFC3339)),
			Fix: &finding.Fix{
				Note: "Log in as a normal user and use sudo; disable root login in sshd_config.",
				Diff: "-PermitRootLogin yes\n+PermitRootLogin no",
			},
		})
	}
	if config.InHours(at.Local(), t.from, t.to) {
		out = append(out, finding.Finding{
			Check: "login.odd_hours", Subject: user + " " + ip, Severity: finding.Medium,
			Title:  fmt.Sprintf("login as %s from %s at %s", user, ip, at.Local().Format("15:04")),
			Detail: fmt.Sprintf("%s logged in from %s at %s, inside the configured odd hours (%s).", user, ip, at.Local().Format("15:04"), t.cfg.OddHours),
		})
	}
	delete(t.failures, ip)
	return out
}

func (t *loginTracker) recentFailures(ip string, at time.Time, window time.Duration) int {
	n := 0
	for _, ts := range t.failures[ip] {
		if at.Sub(ts) <= window {
			n++
		}
	}
	return n
}

func (t *loginTracker) failure(ip, user string, at time.Time, window time.Duration) []finding.Finding {
	if t.ignored(ip) {
		return nil
	}
	var keep []time.Time
	for _, ts := range t.failures[ip] {
		if at.Sub(ts) <= window {
			keep = append(keep, ts)
		}
	}
	keep = append(keep, at)
	t.failures[ip] = keep
	if len(t.failures) > 10000 { // bound memory under a distributed attack
		for k := range t.failures {
			delete(t.failures, k)
			break
		}
	}
	burst := max(t.cfg.FailedBurst, 1)
	if len(keep) != burst {
		return nil // report once when the threshold is crossed
	}
	return []finding.Finding{{
		Check: "login.failed_burst", Subject: ip, Severity: finding.High,
		Title:  fmt.Sprintf("%d failed SSH logins from %s within %s", burst, ip, window),
		Detail: fmt.Sprintf("%s failed to log in %d times within %s (last user tried: %s). vetctl does not block addresses itself.", ip, burst, window, user),
		Fix: &finding.Fix{
			Note:     "Block the address with CrowdSec or fail2ban, and make sure password authentication is disabled.",
			Commands: []string{"cscli decisions add --ip " + ip, "fail2ban-client set sshd banip " + ip},
		},
	}}
}

// followLogins reads sshd messages from the journal, or tails auth.log/secure.
func (w *Watcher) followLogins(ctx context.Context) error {
	t := newLoginTracker(w.o.Config.Logins)
	handle := func(msg string, at time.Time) {
		for _, f := range t.line(msg, at) {
			w.Emit(ctx, f)
		}
	}
	if _, ok := w.o.Run.LookPath("journalctl"); ok && w.o.FS.Exists("/run/systemd/system") {
		w.log(scan.Info, "following sshd in the journal")
		return followJournal(ctx, handle)
	}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/messages"} {
		if w.o.FS.Exists(p) {
			w.log(scan.Info, "following %s", p)
			return tailFile(ctx, w.o.FS.Path(p), func(line string) { handle(line, w.o.Now()) })
		}
	}
	return errors.New("no journal and no auth.log, secure or messages file to follow")
}

func followJournal(ctx context.Context, handle func(string, time.Time)) error {
	cmd := exec.CommandContext(ctx, "journalctl", "-f", "-n", "0", "-o", "json", "_COMM=sshd", "_COMM=sshd-session")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		msg, at := parseJournalLine(sc.Bytes())
		if msg != "" {
			handle(msg, at)
		}
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err == nil {
		err = errors.New("journalctl exited")
	}
	return err
}

// parseJournalLine extracts MESSAGE and the realtime timestamp from one
// `journalctl -o json` line. MESSAGE may be a byte array for binary data.
func parseJournalLine(b []byte) (string, time.Time) {
	var e struct {
		Message  json.RawMessage `json:"MESSAGE"`
		Realtime string          `json:"__REALTIME_TIMESTAMP"`
	}
	if json.Unmarshal(b, &e) != nil {
		return "", time.Time{}
	}
	var msg string
	if json.Unmarshal(e.Message, &msg) != nil {
		var raw []byte
		var ints []int
		if json.Unmarshal(e.Message, &ints) == nil {
			for _, i := range ints {
				raw = append(raw, byte(i))
			}
			msg = string(raw)
		}
	}
	at := time.Now()
	var us int64
	if _, err := fmt.Sscan(e.Realtime, &us); err == nil && us > 0 {
		at = time.UnixMicro(us)
	}
	return msg, at
}

// tailFile follows a log file from its end, surviving rotation and truncation.
func tailFile(ctx context.Context, path string, handle func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	rd := bufio.NewReader(f)
	var partial string
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				partial += line
				break
			}
			handle(strings.TrimRight(partial+line, "\r\n"))
			partial = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		cur, err1 := f.Stat()
		disk, err2 := os.Stat(path)
		if err1 != nil || err2 != nil {
			continue
		}
		pos, _ := f.Seek(0, io.SeekCurrent)
		if !os.SameFile(cur, disk) || disk.Size() < pos {
			nf, err := os.Open(path)
			if err != nil {
				continue
			}
			f.Close()
			f = nf
			rd = bufio.NewReader(f)
			partial = ""
		}
	}
}
