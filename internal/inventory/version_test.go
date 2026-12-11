// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		mgr, a, b string
		want      int
	}{
		// dpkg
		{"dpkg", "1.0", "1.0", 0},
		{"dpkg", "1.0", "1.1", -1},
		{"dpkg", "1.10", "1.9", 1},
		{"dpkg", "1:1.0", "2.0", 1},
		{"dpkg", "1.0~rc1", "1.0", -1},
		{"dpkg", "1.0~rc1", "1.0~rc2", -1},
		{"dpkg", "1.0-1", "1.0-2", -1},
		{"dpkg", "1.0-1", "1.0-1+deb12u1", -1},
		{"dpkg", "3.0.13-1~deb12u1", "3.0.15-1~deb12u1", -1},
		{"dpkg", "3.0.11-1~deb12u2", "3.0.11-1~deb12u2", 0},
		{"dpkg", "2.36-9+deb12u4", "2.36-9+deb12u10", -1},
		{"dpkg", "1.0a", "1.0", 1},
		{"dpkg", "1.0", "1.0.", -1},
		{"dpkg", "0001", "1", 0},
		// rpm
		{"rpm", "1.0-1", "1.0-1", 0},
		{"rpm", "1.0-1.el9", "1.0-2.el9", -1},
		{"rpm", "3.0.7-27.el9", "3.0.7-28.el9", -1},
		{"rpm", "1:1.0-1", "2.0-1", 1},
		{"rpm", "1.0~rc1-1", "1.0-1", -1},
		{"rpm", "1.0^git1-1", "1.0-1", 1},
		{"rpm", "1.0^git1-1", "1.0.1-1", -1},
		{"rpm", "2.02-1", "2.2-1", 0},
		{"rpm", "1.0a-1", "1.0-1", 1},
		{"rpm", "5.5p1-1", "5.5p10-1", -1},
		// pacman
		{"pacman", "1.2.3-1", "1.2.3-2", -1},
		{"pacman", "1.2.3", "1.2.3-2", 0},
		{"pacman", "1:1.0-1", "2.0-1", 1},
		{"pacman", "3.0.13-1", "3.0.15-1", -1},
		// apk
		{"apk", "1.2.3-r0", "1.2.3-r1", -1},
		{"apk", "1.2.3-r1", "1.2.4-r0", -1},
		{"apk", "1.2.3_rc1-r0", "1.2.3-r0", -1},
		{"apk", "1.2.3_p1-r0", "1.2.3-r0", 1},
		{"apk", "1.2.3_alpha-r0", "1.2.3_beta-r0", -1},
		{"apk", "1.2-r0", "1.2.1-r0", -1},
		{"apk", "1.2a-r0", "1.2b-r0", -1},
		{"apk", "3.3.2-r0", "3.3.10-r0", -1},
	}
	for _, c := range cases {
		if got := Compare(c.mgr, c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d", c.mgr, c.a, c.b, got, c.want)
		}
		if got := Compare(c.mgr, c.b, c.a); got != -c.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d (reversed)", c.mgr, c.b, c.a, got, -c.want)
		}
	}
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.2.3", "v1.2.4", -1},
		{"v1.10.0", "v1.9.0", 1},
		{"v1.2.3-rc.1", "v1.2.3", -1},
		{"v2.0.0+incompatible", "v2.0.0", 0},
	}
	for _, c := range cases {
		if got := compareSemver(c.a, c.b); got != c.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
