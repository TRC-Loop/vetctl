// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"strings"

	"github.com/TRC-Loop/vetctl/internal/host"
)

// Ecosystem returns the OSV ecosystem for packages of the given
// distribution, or "" when OSV has no data for it.
func Ecosystem(o host.OS) string {
	major, _, _ := strings.Cut(o.VersionID, ".")
	switch o.ID {
	case "debian":
		if major == "" {
			return ""
		}
		return "Debian:" + major
	case "ubuntu":
		if o.VersionID == "" {
			return ""
		}
		// OSV names LTS releases "Ubuntu:24.04:LTS" and others "Ubuntu:24.10".
		if isUbuntuLTS(o.VersionID) {
			return "Ubuntu:" + o.VersionID + ":LTS"
		}
		return "Ubuntu:" + o.VersionID
	case "alpine":
		parts := strings.Split(o.VersionID, ".")
		if len(parts) < 2 {
			return ""
		}
		return "Alpine:v" + parts[0] + "." + parts[1]
	case "rocky":
		if major == "" {
			return ""
		}
		return "Rocky Linux:" + major
	case "almalinux":
		if major == "" {
			return ""
		}
		return "AlmaLinux:" + major
	case "rhel":
		if major == "" {
			return ""
		}
		return "Red Hat:enterprise_linux:" + major + "::baseos"
	}
	return ""
}

// isUbuntuLTS reports whether an Ubuntu version is an LTS release: even
// years, April releases (e.g. 20.04, 22.04, 24.04).
func isUbuntuLTS(v string) bool {
	y, m, ok := strings.Cut(v, ".")
	if !ok || m != "04" || len(y) != 2 {
		return false
	}
	return (y[1]-'0')%2 == 0
}

// EcosystemVariants returns every OSV ecosystem a package may be listed
// under. Red Hat splits advisories by repository, so both BaseOS and
// AppStream are queried.
func EcosystemVariants(eco string) []string {
	if base, ok := strings.CutSuffix(eco, "::baseos"); ok && strings.HasPrefix(eco, "Red Hat:") {
		return []string{eco, base + "::appstream"}
	}
	if eco == "" {
		return nil
	}
	return []string{eco}
}

// ManagerFor returns the package manager of a distribution family.
func ManagerFor(f host.Family) string {
	switch f {
	case host.FamilyDebian:
		return "dpkg"
	case host.FamilyRHEL:
		return "rpm"
	case host.FamilyAlpine:
		return "apk"
	case host.FamilyArch:
		return "pacman"
	}
	return ""
}
