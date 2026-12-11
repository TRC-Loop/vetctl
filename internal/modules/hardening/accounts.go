// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package hardening

import (
	"context"
	"encoding/binary"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/rules"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// SudoRule is one sudoers line granting NOPASSWD.
type SudoRule struct {
	File string
	Line int
	Text string
	All  bool // the command list is ALL
}

// ParseSudoers returns the NOPASSWD rules in one sudoers file.
func ParseSudoers(file, data string) []SudoRule {
	var out []SudoRule
	lines := strings.Split(data, "\n")
	for i := 0; i < len(lines); i++ {
		n := i + 1
		line := strings.TrimSpace(lines[i])
		// Join continuation lines.
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimSpace(lines[i])
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Defaults") {
			continue
		}
		if !strings.Contains(line, "NOPASSWD:") {
			continue
		}
		cmds := line[strings.LastIndex(line, "NOPASSWD:")+len("NOPASSWD:"):]
		all := false
		for c := range strings.SplitSeq(cmds, ",") {
			if strings.TrimSpace(c) == "ALL" {
				all = true
			}
		}
		out = append(out, SudoRule{File: file, Line: n, Text: line, All: all})
	}
	return out
}

func sudoersFiles(fsys sysx.FS) []string {
	files := []string{"/etc/sudoers"}
	entries, err := fsys.ReadDir("/etc/sudoers.d")
	if err == nil {
		for _, e := range entries {
			name := e.Name()
			// sudo skips files ending in "~" or containing ".".
			if e.IsDir() || strings.HasSuffix(name, "~") || strings.Contains(name, ".") {
				continue
			}
			files = append(files, path.Join("/etc/sudoers.d", name))
		}
	}
	return files
}

func checkSudoers(_ context.Context, env *scan.Env, r *scan.Reporter) {
	var found []SudoRule
	readable := false
	for _, f := range sudoersFiles(env.FS) {
		b, err := env.FS.ReadFile(f)
		if err != nil {
			continue
		}
		readable = true
		found = append(found, ParseSudoers(f, string(b))...)
	}
	if !readable {
		r.Debug("sudoers not readable, skipping NOPASSWD check")
		return
	}
	r.AddTotal(1)
	if len(found) == 0 {
		r.Pass("sudo.nopasswd", "sudo requires a password for every rule")
		return
	}
	r.AddTotal(len(found) - 1)
	for _, s := range found {
		sev := finding.Low
		what := "specific commands"
		if s.All {
			sev = finding.High
			what = "any command"
		}
		who, _, _ := strings.Cut(s.Text, " ")
		r.Find(finding.Finding{
			Check:    "sudo.nopasswd",
			Subject:  s.File + ":" + s.Text,
			Severity: sev,
			Title:    fmt.Sprintf("sudo: %s may run %s as root without a password", who, what),
			Detail: fmt.Sprintf("%s line %d: %s\n\nAnyone who gets a shell as this user (for example through a leaked SSH key "+
				"or a compromised service) becomes root instantly.", s.File, s.Line, s.Text),
			Fix: &finding.Fix{
				Commands: []string{"visudo -f " + s.File},
				Note:     "Remove NOPASSWD, or limit it to the exact commands automation needs (full paths, no wildcards).",
			},
			Evidence: map[string]any{"file": s.File, "line": s.Line},
		})
	}
}

// shadowEntry is one line of /etc/shadow.
type shadowEntry struct {
	Name       string
	Hash       string
	LastChange int // days since epoch
}

func readShadow(fsys sysx.FS) ([]shadowEntry, error) {
	b, err := fsys.ReadFile("/etc/shadow")
	if err != nil {
		return nil, err
	}
	var out []shadowEntry
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 3 {
			continue
		}
		lc, _ := strconv.Atoi(f[2])
		out = append(out, shadowEntry{Name: f[0], Hash: f[1], LastChange: lc})
	}
	return out, nil
}

// usablePassword reports whether a hash allows password login.
func usablePassword(hash string) bool {
	return hash != "" && !strings.HasPrefix(hash, "!") && !strings.HasPrefix(hash, "*")
}

func checkShadow(_ context.Context, env *scan.Env, r *scan.Reporter) {
	entries, err := readShadow(env.FS)
	if err != nil {
		r.Debug("cannot read /etc/shadow: %v", err)
		return
	}
	r.AddTotal(1)
	var empty []string
	for _, e := range entries {
		if e.Hash == "" {
			empty = append(empty, e.Name)
		}
	}
	if len(empty) == 0 {
		r.Pass("accounts.empty_password", "no account has an empty password")
		return
	}
	r.AddTotal(len(empty) - 1)
	for _, name := range empty {
		r.Find(finding.Finding{
			Check:    "accounts.empty_password",
			Subject:  name,
			Severity: finding.Critical,
			Title:    fmt.Sprintf("account %s has an empty password", name),
			Detail:   "The account can log in locally (and over SSH if PermitEmptyPasswords is on) without any password.",
			Fix: &finding.Fix{
				Commands: []string{"passwd -l " + name},
				Note:     "Lock the account, or set a password with passwd " + name + ".",
			},
		})
	}
}

func checkUID0(_ context.Context, env *scan.Env, r *scan.Reporter) {
	accts, err := rules.ReadPasswd(env.FS)
	if err != nil {
		r.Error(fmt.Errorf("read /etc/passwd: %w", err))
		return
	}
	r.AddTotal(1)
	var extra []string
	for _, a := range accts {
		if a.UID == 0 && a.Name != "root" {
			extra = append(extra, a.Name)
		}
	}
	if len(extra) == 0 {
		r.Pass("accounts.uid0", "root is the only account with UID 0")
		return
	}
	r.AddTotal(len(extra) - 1)
	for _, name := range extra {
		r.Find(finding.Finding{
			Check:    "accounts.uid0",
			Subject:  name,
			Severity: finding.Critical,
			Title:    fmt.Sprintf("account %s has UID 0 (root)", name),
			Detail:   "A second account with UID 0 is a full root account under another name, a classic backdoor.",
			Fix: &finding.Fix{
				Commands: []string{"grep ':0:' /etc/passwd", "userdel " + name},
				Note:     "Find out who created it and why before deleting it.",
			},
		})
	}
}

// LastLogins parses /var/log/lastlog (one 292 byte record per UID:
// int32 time, 32 byte line, 256 byte host) into UID to last login time.
func LastLogins(data []byte) map[int]time.Time {
	const size = 292
	out := map[int]time.Time{}
	for uid := 0; (uid+1)*size <= len(data); uid++ {
		t := binary.LittleEndian.Uint32(data[uid*size:])
		if t != 0 {
			out[uid] = time.Unix(int64(t), 0)
		}
	}
	return out
}

func checkUnusedAccounts(_ context.Context, env *scan.Env, r *scan.Reporter) {
	days := env.Config.Hardening.UnusedAccountDays
	if days <= 0 {
		return
	}
	accts, err := rules.ReadPasswd(env.FS)
	if err != nil {
		return
	}
	shadow, err := readShadow(env.FS)
	if err != nil {
		r.Debug("cannot read /etc/shadow, skipping unused account check")
		return
	}
	data, err := env.FS.ReadFile("/var/log/lastlog")
	if err != nil || len(data) == 0 {
		r.Debug("no /var/log/lastlog, skipping unused account check")
		return
	}
	last := LastLogins(data)
	hashes := map[string]shadowEntry{}
	for _, s := range shadow {
		hashes[s.Name] = s
	}
	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	cutoff := now.AddDate(0, 0, -days)
	var stale []string
	for _, a := range accts {
		if a.UID < 1000 || !a.Interactive() || slices.Contains(env.Config.Hardening.IgnoreUsers, a.Name) {
			continue
		}
		s, ok := hashes[a.Name]
		hasKeys := env.FS.Exists(path.Join(a.Home, ".ssh/authorized_keys"))
		if !(ok && usablePassword(s.Hash)) && !hasKeys {
			continue // cannot log in anyway
		}
		t, seen := last[a.UID]
		created := time.Unix(int64(s.LastChange)*86400, 0)
		if seen && t.After(cutoff) {
			continue
		}
		if !seen && s.LastChange > 0 && created.After(cutoff) {
			continue // new account
		}
		stale = append(stale, a.Name)
		when := "never logged in"
		if seen {
			when = "last login " + t.Format("2006-01-02")
		}
		r.AddTotal(1)
		r.Find(finding.Finding{
			Check:    "accounts.unused",
			Subject:  a.Name,
			Severity: finding.Low,
			Title:    fmt.Sprintf("account %s unused for over %d days (%s)", a.Name, days, when),
			Detail:   "Accounts nobody uses still accept logins. Forgotten passwords and keys are a common way in.",
			Fix: &finding.Fix{
				Commands: []string{"usermod --lock --expiredate 1 " + a.Name},
				Note:     "Lock the account if it is no longer needed, or add it to hardening.ignore_users.",
			},
			Evidence: map[string]any{"last_login": when},
		})
	}
	if len(stale) == 0 {
		r.AddTotal(1)
		r.Pass("accounts.unused", fmt.Sprintf("no login account unused for over %d days", days))
	}
}
