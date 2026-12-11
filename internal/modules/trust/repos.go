// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package trust

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Repo is one configured package source.
type Repo struct {
	File      string `json:"file"`
	URI       string `json:"uri"`
	Host      string `json:"host"`
	Suite     string `json:"suite,omitempty"`
	Unsigned  bool   `json:"unsigned,omitempty"` // signature checks disabled
	PPA       bool   `json:"ppa,omitempty"`
	Plaintext bool   `json:"plaintext,omitempty"` // http without signature checks
}

// officialSuffixes are distribution hosts (and their mirror networks).
var officialSuffixes = []string{
	"debian.org", "ubuntu.com", "canonical.com", "launchpad.net", // launchpad only for PPAs, classified separately
	"alpinelinux.org",
	"rockylinux.org", "almalinux.org", "redhat.com", "centos.org", "fedoraproject.org",
	"oracle.com", "amazonaws.com", "amazonlinux.com", "archlinux.org",
}

// isOfficial reports whether host belongs to a distribution or is trusted
// by trust.trusted_repo_hosts. Suffix matches are on label boundaries.
func isOfficial(h string, trusted []string) bool {
	h = strings.ToLower(h)
	for _, s := range append(slices.Clone(trusted), officialSuffixes...) {
		s = strings.ToLower(strings.TrimPrefix(s, "."))
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

func hostOf(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

// ParseAptList parses one-line style sources (sources.list, *.list).
func ParseAptList(file, data string) []Repo {
	var out []Repo
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if !strings.HasPrefix(line, "deb ") && !strings.HasPrefix(line, "deb-src ") {
			continue
		}
		rest := strings.TrimSpace(line[strings.Index(line, " ")+1:])
		opts := ""
		if strings.HasPrefix(rest, "[") {
			end := strings.Index(rest, "]")
			if end < 0 {
				continue
			}
			opts, rest = rest[1:end], strings.TrimSpace(rest[end+1:])
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		r := Repo{File: file, URI: f[0], Host: hostOf(f[0])}
		if len(f) > 1 {
			r.Suite = f[1]
		}
		r.Unsigned = strings.Contains(opts, "trusted=yes")
		out = append(out, r)
	}
	return out
}

// ParseDeb822 parses deb822 style sources (*.sources).
func ParseDeb822(file, data string) []Repo {
	var out []Repo
	for stanza := range strings.SplitSeq(data, "\n\n") {
		fields := map[string]string{}
		for line := range strings.SplitSeq(stanza, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok || strings.HasPrefix(line, " ") {
				continue
			}
			fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
		if strings.EqualFold(fields["enabled"], "no") {
			continue
		}
		for _, uri := range strings.Fields(fields["uris"]) {
			out = append(out, Repo{
				File:     file,
				URI:      uri,
				Host:     hostOf(uri),
				Suite:    strings.Fields(fields["suites"] + " ")[0],
				Unsigned: strings.EqualFold(fields["trusted"], "yes"),
			})
		}
	}
	return out
}

// ParseYumRepo parses a .repo file and returns its enabled repositories.
func ParseYumRepo(file, data string) []Repo {
	var out []Repo
	type section struct {
		name                      string
		enabled, gpgcheck         string
		baseurl, mirror, metalink string
	}
	var cur *section
	flush := func() {
		if cur == nil || cur.enabled == "0" {
			return
		}
		uri := cur.baseurl
		if uri == "" {
			uri = cur.metalink
		}
		if uri == "" {
			uri = cur.mirror
		}
		uri = strings.Fields(uri + " ")[0]
		if uri == "" {
			return
		}
		out = append(out, Repo{File: file, URI: uri, Host: hostOf(uri), Suite: cur.name, Unsigned: cur.gpgcheck == "0"})
	}
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			cur = &section{name: line[1 : len(line)-1]}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "enabled":
			cur.enabled = v
		case "gpgcheck":
			cur.gpgcheck = v
		case "baseurl":
			cur.baseurl = v
		case "mirrorlist":
			cur.mirror = v
		case "metalink":
			cur.metalink = v
		}
	}
	flush()
	return out
}

// ParseApkRepos parses /etc/apk/repositories.
func ParseApkRepos(file, data string) []Repo {
	var out []Repo
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "@") { // tagged repo: "@edge https://..."
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			line = f[1]
		}
		out = append(out, Repo{File: file, URI: line, Host: hostOf(line)})
	}
	return out
}

func readRepos(fsys sysx.FS, family host.Family) []Repo {
	var out []Repo
	read := func(glob string, parse func(string, string) []Repo) {
		files, _ := fsys.Glob(glob)
		for _, f := range files {
			if b, err := fsys.ReadFile(f); err == nil {
				out = append(out, parse(f, string(b))...)
			}
		}
	}
	switch family {
	case host.FamilyDebian:
		read("/etc/apt/sources.list", ParseAptList)
		read("/etc/apt/sources.list.d/*.list", ParseAptList)
		read("/etc/apt/sources.list.d/*.sources", ParseDeb822)
	case host.FamilyRHEL:
		read("/etc/yum.repos.d/*.repo", ParseYumRepo)
	case host.FamilyAlpine:
		read("/etc/apk/repositories", ParseApkRepos)
	}
	for i := range out {
		h := strings.ToLower(out[i].Host)
		out[i].PPA = h == "ppa.launchpad.net" || h == "ppa.launchpadcontent.net"
		out[i].Plaintext = strings.HasPrefix(out[i].URI, "http://") && out[i].Unsigned
	}
	return out
}

func checkRepos(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	fam := env.Host.OS.Family
	if fam == host.FamilyArch {
		checkPacman(ctx, env, r)
		return
	}
	repos := readRepos(env.FS, fam)
	if len(repos) == 0 {
		return
	}
	trusted := env.Config.Trust.TrustedRepoHosts
	seen := map[string]bool{}
	third, unsigned := 0, 0
	for _, rp := range repos {
		key := rp.URI + " " + rp.Suite
		if seen[key] {
			continue
		}
		seen[key] = true
		if rp.Unsigned {
			unsigned++
			r.AddTotal(1)
			r.Find(finding.Finding{
				Check:    "repos.unsigned",
				Subject:  rp.URI,
				Severity: finding.High,
				Title:    "package signatures not checked for repository " + rp.URI,
				Detail: fmt.Sprintf("%s disables signature verification for %s (trusted=yes or gpgcheck=0). Anyone who can "+
					"tamper with the download (a mirror, a proxy, plain HTTP) can install arbitrary packages as root.", rp.File, rp.URI),
				Fix: &finding.Fix{
					Note:     "Import the repository's signing key and remove trusted=yes or set gpgcheck=1.",
					Commands: []string{"grep -rn 'trusted=yes\\|gpgcheck=0' " + path.Dir(rp.File)},
				},
				Evidence: map[string]any{"file": rp.File},
			})
		}
		if rp.Host == "" || isOfficial(rp.Host, trusted) && !rp.PPA {
			continue
		}
		third++
		kind := "third-party repository"
		if rp.PPA {
			kind = "PPA"
		}
		r.AddTotal(1)
		r.Find(finding.Finding{
			Check:    "repos.third_party",
			Subject:  rp.URI,
			Severity: finding.Low,
			Title:    fmt.Sprintf("%s enabled: %s", kind, rp.URI),
			Detail: fmt.Sprintf("%s adds %s. Packages from it run as root during installation and are trusted like "+
				"distribution packages. Keep only sources you still need and trust.", rp.File, rp.URI),
			Fix: &finding.Fix{
				Note: "If the source is expected, add its host to trust.trusted_repo_hosts or accept this finding.",
			},
			Evidence: map[string]any{"file": rp.File, "suite": rp.Suite},
		})
	}
	if third == 0 && unsigned == 0 {
		r.AddTotal(1)
		r.Pass("repos.third_party", fmt.Sprintf("only distribution repositories configured (%d)", len(seen)))
	}
}

func checkPacman(ctx context.Context, env *scan.Env, r *scan.Reporter) {
	if b, err := env.FS.ReadFile("/etc/pacman.conf"); err == nil {
		r.AddTotal(1)
		never := false
		for line := range strings.SplitSeq(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "SigLevel") && strings.Contains(line, "Never") {
				never = true
			}
		}
		if never {
			r.Find(finding.Finding{
				Check:    "repos.unsigned",
				Subject:  "/etc/pacman.conf",
				Severity: finding.High,
				Title:    "pacman does not check package signatures (SigLevel = Never)",
				Detail:   "/etc/pacman.conf sets SigLevel = Never, so tampered packages are installed without complaint.",
				Fix:      &finding.Fix{Diff: "--- /etc/pacman.conf\n+++ /etc/pacman.conf\n-SigLevel = Never\n+SigLevel = Required DatabaseOptional"},
			})
		} else {
			r.Pass("repos.unsigned", "pacman checks package signatures")
		}
	}
	res, err := env.Run.Run(ctx, "pacman", "-Qm")
	if err != nil {
		return
	}
	var foreign []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(res.Stdout)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			foreign = append(foreign, line)
		}
	}
	r.AddTotal(1)
	if len(foreign) == 0 {
		r.Pass("repos.third_party", "no foreign (AUR or manually installed) packages")
		return
	}
	r.Find(finding.Finding{
		Check:    "repos.third_party",
		Subject:  "aur",
		Severity: finding.Low,
		Title:    fmt.Sprintf("%d foreign packages (AUR or manually installed)", len(foreign)),
		Detail: "These packages do not come from the configured repositories. AUR packages are built from " +
			"user submitted PKGBUILDs and get no security updates through pacman -Syu.",
		Fix:      &finding.Fix{Commands: []string{"pacman -Qm"}, Note: "Review the list and remove what you no longer need."},
		Evidence: map[string]any{"packages": foreign},
	})
}
