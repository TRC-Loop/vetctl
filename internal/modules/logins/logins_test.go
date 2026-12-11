// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package logins

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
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

var now = time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)

func runModule(t *testing.T, env *scan.Env) *report.Report {
	t.Helper()
	env.Now = func() time.Time { return now }
	if env.Config == nil {
		env.Config = config.Default()
		env.Config.General.CacheDir = t.TempDir()
	}
	eng := &scan.Engine{Modules: []scan.Module{New()}}
	rep := eng.Run(context.Background(), env)
	for _, e := range rep.Errors {
		t.Logf("report error: %s", e.Message)
	}
	return rep
}

func journalLine(t time.Time, comm, msg string, cur int) string {
	b, _ := json.Marshal(map[string]string{
		"MESSAGE": msg, "_COMM": comm, "__CURSOR": fmt.Sprintf("s=abc;i=%d", cur),
		"__REALTIME_TIMESTAMP": fmt.Sprint(t.UnixMicro()),
	})
	return string(b)
}

func bySubject(rep *report.Report) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		out[f.Subject] = f
	}
	return out
}

func TestJournaldFirstScan(t *testing.T) {
	base := now.Add(-time.Hour)
	var lines []string
	for i := range 12 {
		lines = append(lines, journalLine(base.Add(time.Duration(i)*5*time.Second), "sshd",
			fmt.Sprintf("Failed password for invalid user admin%d from 1.2.3.4 port 4000%d ssh2", i, i), i))
	}
	for i := range 3 {
		lines = append(lines, journalLine(base.Add(time.Duration(i)*time.Second), "sshd",
			"Failed password for root from 7.7.7.7 port 22 ssh2", 50+i))
	}
	lines = append(lines,
		journalLine(base.Add(2*time.Minute), "sshd", "Accepted password for bob from 1.2.3.4 port 5000 ssh2", 100),
		journalLine(base.Add(3*time.Minute), "sshd-session", "Accepted publickey for root from 5.6.7.8 port 5001 ssh2: ED25519 SHA256:x", 101),
		journalLine(base.Add(4*time.Minute), "sudo", "    carol : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/carol ; USER=root ; COMMAND=/bin/ls", 102),
		`{"MESSAGE":[1,2,3],"_COMM":"sshd","__REALTIME_TIMESTAMP":"1","__CURSOR":"s=abc;i=103"}`,
	)
	run := sysx.NewFake()
	run.Set("journalctl "+strings.Join(journalArgs("", now.Add(-firstWindow)), " "), strings.Join(lines, "\n")+"\n")
	run.Commands["fail2ban-client"] = true
	env := &scan.Env{FS: sysx.FS{Root: t.TempDir()}, Run: run, Host: host.Info{Systemd: true}}
	rep := runModule(t, env)
	got := bySubject(rep)

	if f, ok := got["burst-success:1.2.3.4"]; !ok || f.Severity != finding.Critical {
		t.Errorf("missing critical burst-success: %+v", got)
	} else if !strings.Contains(strings.Join(f.Fix.Commands, " "), "fail2ban-client set sshd banip 1.2.3.4") {
		t.Errorf("fix = %+v", f.Fix)
	}
	if _, ok := got["burst:7.7.7.7"]; ok {
		t.Error("3 failures must not be a burst")
	}
	if f, ok := got["root:5.6.7.8"]; !ok || f.Severity != finding.High {
		t.Errorf("missing root login: %+v", got)
	}
	if f, ok := got["sudo:carol"]; !ok || f.Severity != finding.Low || f.Evidence["attempts"] != 3 {
		t.Errorf("sudo = %+v", f)
	}
	for s := range got {
		if strings.HasPrefix(s, "newip:") || strings.HasPrefix(s, "oddhours:") {
			t.Errorf("unexpected %s on first scan", s)
		}
	}
	var cur cursor
	if !rep.GetState("logins.cursor", &cur) || cur.Journal != "s=abc;i=103" || !cur.Since.Equal(now) {
		t.Errorf("cursor = %+v", cur)
	}
	var known []string
	if !rep.GetState("logins.known_ips", &known) || len(known) != 2 {
		t.Errorf("known ips = %v", known)
	}
}

func TestAuthLogSecondScan(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "var/log/auth.log")
	os.MkdirAll(filepath.Dir(logPath), 0o755)
	old := "Dec 11 01:00:00 web sshd[1]: Accepted publickey for alice from 5.6.7.8 port 1 ssh2\n"
	fresh := "Dec 11 02:30:00 web sshd[2]: Accepted publickey for alice from 9.9.9.9 port 2 ssh2\n" +
		"2026-12-11T13:00:00.000000+00:00 web su[3]: FAILED SU (to root) dave on pts/1\n" +
		"Dec 11 13:10:00 web sshd[4]: Accepted password for eve from 10.0.0.5 port 3 ssh2\n" +
		"garbage line\n"
	os.WriteFile(logPath, []byte(old+fresh), 0o640)
	st, _ := os.Stat(logPath)

	prev := &report.Report{}
	prev.SetState("logins.cursor", cursor{Since: now.Add(-13 * time.Hour), AuthLog: &fileCursor{Path: "/var/log/auth.log", Inode: inode(st), Offset: int64(len(old))}})
	prev.SetState("logins.known_ips", []string{"5.6.7.8"})

	cfg := config.Default()
	cfg.General.CacheDir = t.TempDir()
	cfg.Logins.IgnoreIPs = []string{"10.0.0.0/8"}
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: sysx.NewFake(), Previous: prev}
	rep := runModule(t, env)
	got := bySubject(rep)
	if _, ok := got["newip:9.9.9.9"]; !ok {
		t.Errorf("missing new IP: %v", got)
	}
	if f, ok := got["oddhours:alice@9.9.9.9"]; !ok || f.Severity != finding.Medium {
		t.Errorf("missing odd hours: %v", got)
	}
	if _, ok := got["su:dave"]; !ok {
		t.Errorf("missing su failure: %v", got)
	}
	if _, ok := got["newip:5.6.7.8"]; ok {
		t.Error("old line was re-read")
	}
	for s := range got {
		if strings.Contains(s, "10.0.0.5") {
			t.Errorf("ignored IP reported: %s", s)
		}
	}
	var cur cursor
	if !rep.GetState("logins.cursor", &cur) || cur.AuthLog == nil || cur.AuthLog.Offset != int64(len(old+fresh)) {
		t.Errorf("cursor = %+v", cur.AuthLog)
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		prog, msg string
		kind      kind
		user, ip  string
	}{
		{"sshd", "Failed password for invalid user  from 1.1.1.1 port 22 ssh2", failed, "", "1.1.1.1"},
		{"sshd", "Failed publickey for root from 2001:db8::1 port 22 ssh2", failed, "root", "2001:db8::1"},
		{"sshd", "Invalid user oracle from 3.3.3.3 port 50000", invalidUser, "oracle", "3.3.3.3"},
		{"sshd", "error: maximum authentication attempts exceeded for invalid user x from 4.4.4.4 port 1 ssh2 [preauth]", failed, "x", "4.4.4.4"},
		{"sshd", "Accepted keyboard-interactive/pam for bob from 5.5.5.5 port 1 ssh2", accepted, "bob", "5.5.5.5"},
		{"sudo", "bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh", sudoFail, "bob", ""},
		{"su", "FAILED su for root by mallory", suFail, "mallory", ""},
	}
	for _, c := range cases {
		e, ok := parseMessage(c.prog, c.msg, now)
		if !ok || e.Kind != c.kind || e.User != c.user || e.IP != c.ip {
			t.Errorf("%q: got %+v %v", c.msg, e, ok)
		}
	}
	if _, ok := parseMessage("sshd", "Connection closed by 1.2.3.4 port 22", now); ok {
		t.Error("unrelated line parsed")
	}
	tm, prog, msg, ok := parseSyslogLine("Jan  2 03:04:05 host sshd[9]: hello", now)
	if !ok || prog != "sshd" || msg != "hello" || tm.Year() != 2026 || tm.Day() != 2 {
		t.Errorf("syslog = %v %q %q %v", tm, prog, msg, ok)
	}
	// A December line read in January belongs to the previous year.
	jan := time.Date(2027, 1, 1, 0, 30, 0, 0, time.UTC)
	if tm, _, _, ok := parseSyslogLine("Dec 31 23:59:00 h sshd[1]: x", jan); !ok || tm.Year() != 2026 {
		t.Errorf("year rollover = %v", tm)
	}
}

func TestWtmp(t *testing.T) {
	rec := func(typ int16, user, host string, ip []byte, sec int32) []byte {
		r := make([]byte, utmpSize)
		binary.LittleEndian.PutUint16(r[0:], uint16(typ))
		copy(r[44:], user)
		copy(r[76:], host)
		binary.LittleEndian.PutUint32(r[340:], uint32(sec))
		copy(r[348:], ip)
		return r
	}
	var b []byte
	b = append(b, rec(7, "alice", "1.2.3.4", []byte{1, 2, 3, 4}, 1000)...)
	b = append(b, rec(7, "root", "", nil, 1001)...)                // console login
	b = append(b, rec(8, "bob", "h", []byte{9, 9, 9, 9}, 1002)...) // DEAD_PROCESS
	b = append(b, rec(7, "carol", "host.example", nil, 1003)...)
	evs := parseWtmp(b)
	if len(evs) != 2 || evs[0].IP != "1.2.3.4" || evs[0].User != "alice" || evs[1].IP != "host.example" {
		t.Fatalf("wtmp = %+v", evs)
	}
}
