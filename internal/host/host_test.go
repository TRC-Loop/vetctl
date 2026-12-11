// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package host

import "testing"

func TestParseOSRelease(t *testing.T) {
	cases := []struct {
		data   string
		family Family
		id     string
	}{
		{"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n", FamilyDebian, "ubuntu"},
		{"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n", FamilyRHEL, "rocky"},
		{"ID=alpine\nVERSION_ID=3.20.3\n", FamilyAlpine, "alpine"},
		{"ID=arch\n", FamilyArch, "arch"},
		{"ID=gentoo\n", FamilyUnknown, "gentoo"},
	}
	for _, c := range cases {
		o := ParseOSRelease(c.data)
		if o.Family != c.family || o.ID != c.id {
			t.Errorf("%q: got %s/%s, want %s/%s", c.data, o.ID, o.Family, c.id, c.family)
		}
	}
}
