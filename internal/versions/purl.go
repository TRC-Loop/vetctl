// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/inventory"
)

// escape percent-encodes a purl component, keeping unreserved characters.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
		}
	}
	return b.String()
}

// PURL builds a package URL from its parts. namespace may contain "/".
func PURL(typ, namespace, name, version string, qualifiers map[string]string) string {
	var b strings.Builder
	b.WriteString("pkg:" + typ + "/")
	if namespace != "" {
		parts := strings.Split(namespace, "/")
		for i, p := range parts {
			parts[i] = escape(p)
		}
		b.WriteString(strings.Join(parts, "/") + "/")
	}
	b.WriteString(escape(name))
	if version != "" {
		b.WriteString("@" + escape(version))
	}
	if len(qualifiers) > 0 {
		keys := make([]string, 0, len(qualifiers))
		for k, v := range qualifiers {
			if v != "" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i == 0 {
				b.WriteByte('?')
			} else {
				b.WriteByte('&')
			}
			b.WriteString(k + "=" + escape(qualifiers[k]))
		}
	}
	return b.String()
}

func osPURL(p inventory.Package, os host.OS) string {
	distro := os.ID
	if os.VersionID != "" {
		distro += "-" + os.VersionID
	}
	q := map[string]string{"arch": p.Arch, "distro": distro}
	switch p.Manager {
	case "dpkg":
		ns := os.ID
		if ns == "" {
			ns = "debian"
		}
		if p.SourceName != "" && p.SourceName != p.Name {
			q["upstream"] = p.SourceName
		}
		return PURL("deb", ns, p.Name, p.Version, q)
	case "rpm":
		ver := p.Version
		if e, rest, ok := strings.Cut(ver, ":"); ok && isDigits(e) {
			q["epoch"] = e
			ver = rest
		}
		return PURL("rpm", orDefault(os.ID, "redhat"), p.Name, ver, q)
	case "apk":
		return PURL("apk", "alpine", p.Name, p.Version, q)
	case "pacman":
		return PURL("alpm", orDefault(os.ID, "arch"), p.Name, p.Version, q)
	}
	return PURL("generic", "", p.Name, p.Version, q)
}

func depPURL(d inventory.Dependency) string {
	switch d.Ecosystem {
	case "Go":
		ns, name := splitLast(d.Name)
		return PURL("golang", ns, name, d.Version, nil)
	case "npm":
		if strings.HasPrefix(d.Name, "@") {
			ns, name := splitLast(d.Name)
			return PURL("npm", ns, name, d.Version, nil)
		}
		return PURL("npm", "", d.Name, d.Version, nil)
	case "PyPI":
		return PURL("pypi", "", strings.ReplaceAll(strings.ToLower(d.Name), "_", "-"), d.Version, nil)
	case "crates.io":
		return PURL("cargo", "", d.Name, d.Version, nil)
	}
	return PURL("generic", "", d.Name, d.Version, nil)
}

func imagePURL(r Ref, id string) string {
	ns, name := splitLast(r.Repo)
	q := map[string]string{"tag": r.Tag}
	if r.Registry != "docker.io" {
		q["repository_url"] = r.Registry + "/" + r.Repo
	}
	ver := id
	if ver == "" {
		ver = r.Tag
	}
	return PURL("docker", ns, name, ver, q)
}

func splitLast(s string) (string, string) {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", s
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// Ref is a parsed image reference.
type Ref struct {
	Registry string // docker.io, ghcr.io, registry.example.com:5000
	Repo     string // library/nginx, jc21/nginx-proxy-manager
	Tag      string
}

// ParseRef parses "nginx", "nginx:1.27", "ghcr.io/org/app:v1" or
// "localhost:5000/app". Digests are dropped.
func ParseRef(s string) Ref {
	s, _, _ = strings.Cut(s, "@")
	r := Ref{Registry: "docker.io", Tag: "latest"}
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		r.Tag = s[i+1:]
		s = s[:i]
	}
	first, rest, hasSlash := strings.Cut(s, "/")
	if hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.Registry = first
		s = rest
	}
	if r.Registry == "index.docker.io" || r.Registry == "registry-1.docker.io" {
		r.Registry = "docker.io"
	}
	if r.Registry == "docker.io" && !strings.Contains(s, "/") {
		s = "library/" + s
	}
	r.Repo = s
	return r
}

// Display renders the short form: "nginx", "jc21/nginx-proxy-manager", "ghcr.io/org/app".
func (r Ref) Display() string {
	if r.Registry == "docker.io" {
		return strings.TrimPrefix(r.Repo, "library/")
	}
	return r.Registry + "/" + r.Repo
}

// String renders the full reference with tag.
func (r Ref) String() string { return r.Display() + ":" + r.Tag }
