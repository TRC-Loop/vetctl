// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package rules

import (
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Account is one line of /etc/passwd.
type Account struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

// Interactive reports whether the account has a login shell.
func (a Account) Interactive() bool {
	s := a.Shell
	return s != "" && !strings.HasSuffix(s, "/nologin") && !strings.HasSuffix(s, "/false") &&
		s != "/bin/sync" && s != "/sbin/halt" && s != "/sbin/shutdown"
}

// ParsePasswd parses /etc/passwd content.
func ParsePasswd(data string) []Account {
	var out []Account
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, Account{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6]})
	}
	return out
}

// ReadPasswd reads /etc/passwd below the root.
func ReadPasswd(fsys sysx.FS) ([]Account, error) {
	b, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	return ParsePasswd(string(b)), nil
}

// ReadGroups reads /etc/group into name to GID.
func ReadGroups(fsys sysx.FS) (map[string]int, error) {
	b, err := fsys.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 3 {
			continue
		}
		if gid, err := strconv.Atoi(f[2]); err == nil {
			out[f[0]] = gid
		}
	}
	return out, nil
}

// lookupID resolves a user or group name (or a numeric ID) to an ID.
func lookupID(name string, names map[string]int) (int, bool) {
	if n, err := strconv.Atoi(name); err == nil {
		return n, true
	}
	id, ok := names[name]
	return id, ok
}
