// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package watcher

import (
	"slices"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

type homeDir struct{ name, home string }

// homes lists users with a real home directory from /etc/passwd.
func homes(fsys sysx.FS) []homeDir {
	b, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return []homeDir{{"root", "/root"}}
	}
	var out []homeDir
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || f[5] == "" || f[5] == "/" || f[5] == "/nonexistent" {
			continue
		}
		if slices.ContainsFunc(out, func(h homeDir) bool { return h.home == f[5] }) {
			continue
		}
		out = append(out, homeDir{f[0], f[5]})
	}
	return out
}

// suidRoots are the directories watched for new SUID files: the configured
// temporary directories plus /usr/local/bin and /usr/local/sbin.
func suidRoots(suspicious []string) []string {
	out := slices.Clone(suspicious)
	for _, d := range []string{"/usr/local/bin", "/usr/local/sbin"} {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}
