// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"strconv"
	"strings"
)

// Compare compares two versions using the rules of the package manager
// (dpkg, rpm, apk, pacman). It returns -1, 0 or 1. Unknown managers fall
// back to rpm style comparison, which works well for most dotted versions.
func Compare(manager, a, b string) int {
	switch manager {
	case "dpkg":
		return compareDpkg(a, b)
	case "apk":
		return compareApk(a, b)
	case "pacman", "rpm":
		return compareEVR(a, b)
	}
	if strings.HasPrefix(manager, "semver") {
		// app ecosystems: "semver", "semver:npm", ...
		return compareSemver(a, b)
	}
	return compareEVR(a, b)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// splitEpoch splits "1:2.3" into 1 and "2.3".
func splitEpoch(v string) (int, string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil {
			return n, v[i+1:]
		}
	}
	return 0, v
}

// ---- dpkg ----

func compareDpkg(a, b string) int {
	ea, ra := splitEpoch(strings.TrimSpace(a))
	eb, rb := splitEpoch(strings.TrimSpace(b))
	if ea != eb {
		return sign(ea - eb)
	}
	ua, va := splitRevision(ra)
	ub, vb := splitRevision(rb)
	if c := dpkgVerrevcmp(ua, ub); c != 0 {
		return c
	}
	return dpkgVerrevcmp(va, vb)
}

func splitRevision(v string) (string, string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

// dpkgVerrevcmp is dpkg's verrevcmp from lib/dpkg/version.c.
func dpkgVerrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		firstDiff := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return sign(firstDiff)
		}
	}
	return 0
}

// ---- rpm / pacman ----

// compareEVR compares epoch:version-release strings the way rpm and
// pacman (alpm_pkg_vercmp) do. The release is only compared when both
// sides have one.
func compareEVR(a, b string) int {
	if a == b {
		return 0
	}
	ea, ra := splitEpoch(strings.TrimSpace(a))
	eb, rb := splitEpoch(strings.TrimSpace(b))
	if ea != eb {
		return sign(ea - eb)
	}
	va, rela, hasA := strings.Cut(ra, "-")
	vb, relb, hasB := strings.Cut(rb, "-")
	if !hasA || !hasB {
		// pacman: a missing release on either side compares versions only.
		va, vb = strings.TrimSuffix(ra, "-"+rela), strings.TrimSuffix(rb, "-"+relb)
		if !hasA {
			va = ra
		}
		if !hasB {
			vb = rb
		}
		return RPMVerCmp(va, vb)
	}
	// rpm splits at the last dash between version and release.
	va, rela = splitRevision(ra)
	vb, relb = splitRevision(rb)
	if c := RPMVerCmp(va, vb); c != 0 {
		return c
	}
	return RPMVerCmp(rela, relb)
}

// RPMVerCmp is rpm's rpmvercmp, including the ~ (pre-release) and ^
// (post-release snapshot) operators.
func RPMVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	one, two := a, b
	isSep := func(c byte) bool { return !isDigit(c) && !isAlpha(c) && c != '~' && c != '^' }
	for len(one) > 0 || len(two) > 0 {
		for len(one) > 0 && isSep(one[0]) {
			one = one[1:]
		}
		for len(two) > 0 && isSep(two[0]) {
			two = two[1:]
		}
		if (len(one) > 0 && one[0] == '~') || (len(two) > 0 && two[0] == '~') {
			if len(one) == 0 || one[0] != '~' {
				return 1
			}
			if len(two) == 0 || two[0] != '~' {
				return -1
			}
			one, two = one[1:], two[1:]
			continue
		}
		if (len(one) > 0 && one[0] == '^') || (len(two) > 0 && two[0] == '^') {
			if len(one) == 0 {
				return -1
			}
			if len(two) == 0 {
				return 1
			}
			if one[0] != '^' {
				return 1
			}
			if two[0] != '^' {
				return -1
			}
			one, two = one[1:], two[1:]
			continue
		}
		if len(one) == 0 || len(two) == 0 {
			break
		}
		isNum := isDigit(one[0])
		take := func(s string) (string, string) {
			i := 0
			for i < len(s) && ((isNum && isDigit(s[i])) || (!isNum && isAlpha(s[i]))) {
				i++
			}
			return s[:i], s[i:]
		}
		var seg1, seg2 string
		seg1, one = take(one)
		seg2, two = take(two)
		if seg2 == "" {
			if isNum {
				return 1
			}
			return -1
		}
		if isNum {
			seg1 = strings.TrimLeft(seg1, "0")
			seg2 = strings.TrimLeft(seg2, "0")
			if len(seg1) != len(seg2) {
				return sign(len(seg1) - len(seg2))
			}
		}
		if c := strings.Compare(seg1, seg2); c != 0 {
			return c
		}
	}
	if len(one) == 0 && len(two) == 0 {
		return 0
	}
	if len(one) == 0 {
		return -1
	}
	return 1
}

// ---- apk ----

type apkVersion struct {
	nums     []string
	letter   byte
	suffixes []apkSuffix
	rev      int
}

type apkSuffix struct {
	rank int
	num  int
}

var apkSuffixRank = map[string]int{
	"alpha": -4, "beta": -3, "pre": -2, "rc": -1,
	"cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5,
}

func parseApk(v string) apkVersion {
	var out apkVersion
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		if n, err := strconv.Atoi(v[i+2:]); err == nil {
			out.rev = n
			v = v[:i]
		}
	}
	main, rest, _ := strings.Cut(v, "_")
	for _, p := range strings.Split(main, ".") {
		// a trailing letter belongs to the last component: 1.2a
		if len(p) > 0 && isAlpha(p[len(p)-1]) {
			out.letter = p[len(p)-1]
			p = p[:len(p)-1]
		}
		out.nums = append(out.nums, p)
	}
	if rest != "" {
		for _, s := range strings.Split(rest, "_") {
			i := 0
			for i < len(s) && isAlpha(s[i]) {
				i++
			}
			rank, ok := apkSuffixRank[s[:i]]
			if !ok {
				rank = 0
			}
			n, _ := strconv.Atoi(s[i:])
			out.suffixes = append(out.suffixes, apkSuffix{rank, n})
		}
	}
	return out
}

func cmpNumStr(a, b string) int {
	na, ea := strconv.Atoi(a)
	nb, eb := strconv.Atoi(b)
	if ea == nil && eb == nil {
		return sign(na - nb)
	}
	return strings.Compare(a, b)
}

func compareApk(a, b string) int {
	va, vb := parseApk(strings.TrimSpace(a)), parseApk(strings.TrimSpace(b))
	for i := 0; i < len(va.nums) && i < len(vb.nums); i++ {
		if c := cmpNumStr(va.nums[i], vb.nums[i]); c != 0 {
			return c
		}
	}
	if len(va.nums) != len(vb.nums) {
		return sign(len(va.nums) - len(vb.nums))
	}
	if va.letter != vb.letter {
		return sign(int(va.letter) - int(vb.letter))
	}
	for i := 0; i < max(len(va.suffixes), len(vb.suffixes)); i++ {
		var sa, sb apkSuffix
		if i < len(va.suffixes) {
			sa = va.suffixes[i]
		}
		if i < len(vb.suffixes) {
			sb = vb.suffixes[i]
		}
		if sa.rank != sb.rank {
			return sign(sa.rank - sb.rank)
		}
		if sa.num != sb.num {
			return sign(sa.num - sb.num)
		}
	}
	return sign(va.rev - vb.rev)
}

// compareSemver compares loose semantic versions such as v1.2.3 or
// 1.2.3-rc.1. Used to pick the highest version of a Go module in go.sum.
func compareSemver(a, b string) int {
	a = strings.TrimSuffix(strings.TrimPrefix(a, "v"), "+incompatible")
	b = strings.TrimSuffix(strings.TrimPrefix(b, "v"), "+incompatible")
	ma, pa, _ := strings.Cut(a, "-")
	mb, pb, _ := strings.Cut(b, "-")
	if c := RPMVerCmp(ma, mb); c != 0 {
		return c
	}
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	return RPMVerCmp(pa, pb)
}
