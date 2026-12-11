// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package privdrop

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// To switches the whole process (all threads) to the named user. It is a
// no-op when not running as root. It returns a description of what happened.
func To(name string) (string, error) {
	if os.Geteuid() != 0 {
		return "not root, nothing to drop", nil
	}
	if name == "" || name == "root" {
		return "staying root (general.user is empty or root)", nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", fmt.Errorf("user %q not found (create it with: useradd --system --no-create-home --shell /usr/sbin/nologin %s): %w", name, name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return "", err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return "", err
	}
	groups := []int{gid}
	if ids, err := u.GroupIds(); err == nil {
		for _, g := range ids {
			if n, err := strconv.Atoi(g); err == nil && n != gid {
				groups = append(groups, n)
			}
		}
	}
	if err := syscall.Setgroups(groups); err != nil {
		return "", fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return "", fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return "", fmt.Errorf("setuid: %w", err)
	}
	if os.Geteuid() == 0 {
		return "", fmt.Errorf("still root after setuid(%d)", uid)
	}
	os.Setenv("HOME", u.HomeDir)
	os.Setenv("USER", u.Username)
	return "dropped privileges to " + name, nil
}
