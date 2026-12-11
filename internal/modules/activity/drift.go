// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package activity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/fswalk"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/modules/surface"
	"github.com/TRC-Loop/vetctl/internal/procfs"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// drift compares baselines with the previous scan.
type drift struct {
	env     *scan.Env
	r       *scan.Reporter
	learned []string
	owners  *inventory.Owners
	pw      []passwdEntry
}

// baseline stores cur under key and returns the previous value and whether
// there was one. Without a previous value the category is learned silently.
func (d *drift) baseline(key, label string, cur []string) (prev map[string]bool, ok bool) {
	if cur == nil {
		cur = []string{}
	}
	slices.Sort(cur)
	d.r.SetState(key, cur)
	var old []string
	if !d.env.PrevState(d.r.StateKey(key), &old) {
		d.learned = append(d.learned, label)
		return nil, false
	}
	prev = map[string]bool{}
	for _, s := range old {
		prev[s] = true
	}
	return prev, true
}

func (d *drift) fileOwners(ctx context.Context) *inventory.Owners {
	if d.owners == nil {
		o, err := inventory.FileOwners(ctx, d.env)
		if err != nil || o == nil {
			o = inventory.NewOwners(map[string]string{})
			o.Complete = false
		}
		d.owners = o
	}
	return d.owners
}

type passwdEntry struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

func (d *drift) passwd() []passwdEntry {
	if d.pw != nil {
		return d.pw
	}
	b, err := d.env.FS.ReadFile("/etc/passwd")
	if err != nil {
		d.r.Error(fmt.Errorf("read /etc/passwd: %w", err))
		d.pw = []passwdEntry{}
		return d.pw
	}
	d.pw = parsePasswd(string(b))
	return d.pw
}

func parsePasswd(data string) []passwdEntry {
	out := []passwdEntry{}
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "+") {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, passwdEntry{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6]})
	}
	return out
}

func (d *drift) users() {
	// Standing checks on /etc/passwd (extra UID 0 accounts) live in the
	// config module; this is drift only.
	pw := d.passwd()
	var cur []string
	for _, u := range pw {
		cur = append(cur, fmt.Sprintf("%s:%d", u.Name, u.UID))
	}
	prev, ok := d.baseline("users", "users", cur)
	if !ok {
		return
	}
	for _, u := range pw {
		key := fmt.Sprintf("%s:%d", u.Name, u.UID)
		if prev[key] {
			continue
		}
		d.r.AddTotal(1)
		sev := finding.Medium
		login := !strings.HasSuffix(u.Shell, "nologin") && !strings.HasSuffix(u.Shell, "false")
		switch {
		case u.UID == 0:
			sev = finding.Critical
		case !login:
			sev = finding.Low
		}
		d.r.Find(finding.Finding{
			Check: "drift.user", Subject: u.Name, Severity: sev,
			Title:  fmt.Sprintf("new user %s (UID %d, shell %s)", u.Name, u.UID, u.Shell),
			Detail: fmt.Sprintf("The account %s was added since the last scan (home %s, shell %s). Package installs create system accounts; a new login account deserves a look.", u.Name, u.Home, u.Shell),
			Fix: &finding.Fix{
				Note:     "If you did not create this account, lock it and check how it appeared.",
				Commands: []string{"getent passwd " + u.Name, "lastlog -u " + u.Name, "passwd -l " + u.Name},
			},
		})
	}
}

func (d *drift) suid(ctx context.Context) {
	idx, err := fswalk.Shared(ctx, d.env)
	if err != nil {
		d.r.Error(fmt.Errorf("filesystem walk: %w", err))
		return
	}
	cur := []string{}
	suspicious := d.env.Config.Behaviour.SuspiciousDirs
	for _, e := range idx.SUID {
		cur = append(cur, e.Path)
		inTemp := slices.ContainsFunc(suspicious, func(dir string) bool { return under(e.Path, dir) })
		inHome := under(e.Path, "/home") || under(e.Path, "/root")
		if inTemp || inHome {
			d.r.AddTotal(1)
			d.r.Find(finding.Finding{
				Check: "suid.location", Subject: e.Path, Severity: finding.High,
				Title:  fmt.Sprintf("SUID/SGID binary in %s: %s", path.Dir(e.Path), e.Path),
				Detail: fmt.Sprintf("%s has the setuid or setgid bit (mode %s, owner UID %d) and lives in a temporary or home directory. Attackers drop SUID shells in such places to regain root.", e.Path, e.Mode, e.UID),
				Fix:    &finding.Fix{Commands: []string{"ls -l " + e.Path, "chmod u-s,g-s " + e.Path}},
			})
		}
	}
	prev, ok := d.baseline("suid", "SUID binaries", cur)
	if !ok {
		return
	}
	owners := d.fileOwners(ctx)
	for _, p := range cur {
		if prev[p] {
			continue
		}
		d.r.AddTotal(1)
		pkg, owned := owners.Owner(p)
		sev := finding.High
		detail := fmt.Sprintf("%s gained the setuid or setgid bit, or appeared, since the last scan and is not owned by any package.", p)
		if owned {
			sev = finding.Medium
			detail = fmt.Sprintf("%s is a new SUID/SGID file from package %s, probably installed or updated since the last scan.", p, pkg)
		}
		d.r.Find(finding.Finding{
			Check: "drift.suid", Subject: p, Severity: sev,
			Title:  "new SUID/SGID binary " + p,
			Detail: detail,
			Fix:    &finding.Fix{Note: "If it is not expected, remove the bit and find out how it was set.", Commands: []string{"ls -l " + p, "chmod u-s,g-s " + p}},
		})
	}
}

func under(p, dir string) bool {
	dir = strings.TrimSuffix(dir, "/")
	return p == dir || strings.HasPrefix(p, dir+"/")
}

var cronGlobs = []string{
	"/etc/crontab", "/etc/anacrontab", "/etc/cron.d/*",
	"/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
	"/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/periodic/*/*",
}

func (d *drift) hashFiles(globs []string) map[string]string {
	out := map[string]string{}
	for _, g := range globs {
		matches, _ := d.env.FS.Glob(g)
		for _, m := range matches {
			st, err := d.env.FS.Stat(m)
			if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
				continue
			}
			b, err := d.env.FS.ReadFile(m)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(b)
			out[m] = hex.EncodeToString(sum[:8])
		}
	}
	return out
}

func (d *drift) cron() {
	files := d.hashFiles(cronGlobs)
	cur := []string{}
	for p, h := range files {
		cur = append(cur, p+" "+h)
	}
	prev, ok := d.baseline("cron", "cron jobs", cur)
	if !ok {
		return
	}
	prevPaths := map[string]bool{}
	for k := range prev {
		p, _, _ := strings.Cut(k, " ")
		prevPaths[p] = true
	}
	paths := sortedKeys(files)
	for _, p := range paths {
		if prev[p+" "+files[p]] {
			continue
		}
		d.r.AddTotal(1)
		title, check := "new cron job "+p, "drift.cron_new"
		if prevPaths[p] {
			title, check = "cron job changed: "+p, "drift.cron_changed"
		}
		d.r.Find(finding.Finding{
			Check: check, Subject: p, Severity: finding.Medium,
			Title:  title,
			Detail: fmt.Sprintf("%s was added or changed since the last scan. Cron is a common way to make malware persistent.", p),
			Fix:    &finding.Fix{Note: "Review the file and remove entries you do not recognize.", Commands: []string{"cat " + p}},
		})
	}
}

var unitDirs = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

func isUnitName(n string) bool {
	for _, ext := range []string{".service", ".timer", ".socket", ".path", ".mount"} {
		if strings.HasSuffix(n, ext) {
			return true
		}
	}
	return false
}

func (d *drift) units(ctx context.Context) {
	cur := []string{}
	admin := map[string]bool{}
	for _, dir := range unitDirs {
		entries, err := d.env.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			p := dir + "/" + name
			switch {
			case e.IsDir() && (strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires")) && dir == "/etc/systemd/system":
				sub, _ := d.env.FS.ReadDir(p)
				for _, s := range sub {
					if isUnitName(s.Name()) {
						k := p + "/" + s.Name()
						cur = append(cur, k)
						admin[k] = true
					}
				}
			case isUnitName(name) && (e.Type().IsRegular() || e.Type()&fs.ModeSymlink != 0):
				if l, err := d.env.FS.Readlink(p); err == nil && l == "/dev/null" {
					continue // masked
				}
				cur = append(cur, p)
				if dir == "/etc/systemd/system" {
					admin[p] = true
				}
			}
		}
	}
	prev, ok := d.baseline("units", "systemd units", cur)
	if !ok {
		return
	}
	owners := d.fileOwners(ctx)
	for _, p := range cur {
		if prev[p] {
			continue
		}
		if !admin[p] {
			if _, owned := owners.Owner(p); owned || !owners.Complete {
				continue // shipped by a package
			}
		}
		d.r.AddTotal(1)
		unit := path.Base(p)
		d.r.Find(finding.Finding{
			Check: "drift.unit", Subject: p, Severity: finding.Medium,
			Title:  "new systemd unit " + unit,
			Detail: fmt.Sprintf("%s was added or enabled since the last scan and does not come from a package. Malware often installs a service to survive reboots.", p),
			Fix: &finding.Fix{
				Note:     "Check what the unit runs. If it is not yours, stop, disable and remove it.",
				Commands: []string{"systemctl cat " + unit, "systemctl disable --now " + unit},
			},
		})
	}
}

// authorizedKey is one parsed key line.
type authorizedKey struct {
	Type        string
	Fingerprint string
	Comment     string
}

// parseAuthorizedKeys parses authorized_keys content, skipping options.
func parseAuthorizedKeys(data string) []authorizedKey {
	var out []authorizedKey
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := fieldsQuoted(line)
		for i := 0; i+1 < len(f); i++ {
			if !isKeyType(f[i]) {
				continue
			}
			blob, err := base64.StdEncoding.DecodeString(f[i+1])
			if err != nil {
				break
			}
			sum := sha256.Sum256(blob)
			k := authorizedKey{Type: f[i], Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}
			if i+2 < len(f) {
				k.Comment = strings.Join(f[i+2:], " ")
			}
			out = append(out, k)
			break
		}
	}
	return out
}

func isKeyType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") || strings.HasPrefix(s, "sk-")
}

// fieldsQuoted splits on spaces outside double quotes (options may contain spaces).
func fieldsQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, c := range s {
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteRune(c)
		case (c == ' ' || c == '\t') && !quoted:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func (d *drift) keys() {
	cur := []string{}
	type loc struct{ user, file, comment string }
	where := map[string]loc{}
	for _, u := range d.passwd() {
		if u.Home == "" || u.Home == "/" || u.Home == "/nonexistent" {
			continue
		}
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			p := path.Join(u.Home, ".ssh", name)
			b, err := d.env.FS.ReadFile(p)
			if err != nil {
				continue
			}
			for _, k := range parseAuthorizedKeys(string(b)) {
				s := u.Name + " " + k.Fingerprint
				if _, dup := where[s]; dup {
					continue
				}
				cur = append(cur, s)
				where[s] = loc{u.Name, p, k.Comment}
			}
		}
	}
	prev, ok := d.baseline("authorized_keys", "SSH keys", cur)
	if !ok {
		return
	}
	for _, s := range cur {
		if prev[s] {
			continue
		}
		l := where[s]
		_, fp, _ := strings.Cut(s, " ")
		d.r.AddTotal(1)
		comment := l.comment
		if comment == "" {
			comment = "no comment"
		}
		d.r.Find(finding.Finding{
			Check: "drift.authorized_key", Subject: s, Severity: finding.High,
			Title:  fmt.Sprintf("new SSH key for %s (%s)", l.user, comment),
			Detail: fmt.Sprintf("A key with fingerprint %s was added to %s since the last scan. Attackers add their own key to keep access.", fp, l.file),
			Fix: &finding.Fix{
				Note:     "If you did not add this key, remove the line and rotate credentials.",
				Commands: []string{"ssh-keygen -lf " + l.file},
			},
			Evidence: map[string]any{"user": l.user, "file": l.file, "fingerprint": fp},
		})
	}
}

func (d *drift) ports(snap *procfs.Snapshot) {
	cur := surface.PortState(snap)
	var old []string
	if !d.env.PrevState("surface.ports", &old) {
		return // learned by the surface module
	}
	prevPorts := map[string]bool{}
	for _, s := range old {
		prevPorts[portKey(s)] = true
	}
	for _, s := range cur {
		if !strings.HasSuffix(s, " public") || prevPorts[portKey(s)] {
			continue
		}
		d.r.AddTotal(1)
		fields := strings.Fields(s)
		d.r.Find(finding.Finding{
			Check: "drift.port", Subject: fields[0], Severity: finding.Medium,
			Title:  fmt.Sprintf("new public port %s (%s)", fields[0], fields[1]),
			Detail: fmt.Sprintf("%s started listening on %s on a public address since the last scan.", fields[1], fields[0]),
			Fix:    &finding.Fix{Commands: []string{"ss -tulpn"}},
		})
	}
}

// portKey is "tcp/22 public" without the process name, so a restart
// under a new name is not reported as a new port.
func portKey(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return s
	}
	if strings.HasSuffix(s, " public") {
		return f[0] + " public"
	}
	return f[0]
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
