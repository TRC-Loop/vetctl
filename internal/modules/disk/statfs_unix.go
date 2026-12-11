// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build linux || darwin

package disk

import "golang.org/x/sys/unix"

func platformStatfs(p string) (fsStat, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(p, &s); err != nil {
		return fsStat{}, err
	}
	return fsStat{
		Blocks: uint64(s.Blocks), Bfree: uint64(s.Bfree), Bavail: uint64(s.Bavail),
		Files: uint64(s.Files), Ffree: uint64(s.Ffree), Bsize: uint64(s.Bsize),
	}, nil
}
