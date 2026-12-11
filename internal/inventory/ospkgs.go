// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"bufio"
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// paragraphs splits a deb822 style file (dpkg status, apk installed db)
// into blocks separated by blank lines.
func paragraphs(data string) []string {
	data = strings.ReplaceAll(data, "\r\n", "\n")
	var out []string
	for p := range strings.SplitSeq(data, "\n\n") {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParseDpkgStatus parses /var/lib/dpkg/status and returns installed packages.
func ParseDpkgStatus(data string) []Package {
	var out []Package
	for _, para := range paragraphs(data) {
		fields := map[string]string{}
		var last string
		for line := range strings.SplitSeq(para, "\n") {
			if line == "" {
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				if last != "" {
					fields[last] += "\n" + strings.TrimSpace(line)
				}
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			last = k
			fields[k] = strings.TrimSpace(v)
		}
		if st := fields["Status"]; st != "" {
			f := strings.Fields(st)
			if len(f) == 0 || f[len(f)-1] != "installed" {
				continue
			}
		}
		name, ver := fields["Package"], fields["Version"]
		if name == "" || ver == "" {
			continue
		}
		p := Package{Name: name, Version: ver, Arch: fields["Architecture"], Manager: "dpkg"}
		p.SourceName, p.SourceVersion = name, ver
		if src := fields["Source"]; src != "" {
			// "Source: openssl" or "Source: openssl (3.0.13-1)"
			sn, sv, ok := strings.Cut(src, " ")
			p.SourceName = sn
			if ok {
				p.SourceVersion = strings.Trim(strings.TrimSpace(sv), "()")
			}
		}
		out = append(out, p)
	}
	return out
}

// ParseApkInstalled parses /lib/apk/db/installed. It also returns the file
// owner map (absolute paths).
func ParseApkInstalled(data string) ([]Package, map[string]string) {
	var out []Package
	owners := map[string]string{}
	for _, para := range paragraphs(data) {
		var p Package
		dir := ""
		var files []string
		for line := range strings.SplitSeq(para, "\n") {
			if len(line) < 2 || line[1] != ':' {
				continue
			}
			v := line[2:]
			switch line[0] {
			case 'P':
				p.Name = v
			case 'V':
				p.Version = v
			case 'A':
				p.Arch = v
			case 'o':
				p.SourceName = v
			case 'F':
				dir = v
			case 'R':
				files = append(files, "/"+path.Join(dir, v))
			}
		}
		if p.Name == "" || p.Version == "" {
			continue
		}
		p.Manager = "apk"
		if p.SourceName == "" {
			p.SourceName = p.Name
		}
		p.SourceVersion = p.Version
		for _, f := range files {
			owners[f] = p.Name
		}
		out = append(out, p)
	}
	return out, owners
}

// ParsePacmanDesc parses one /var/lib/pacman/local/<pkg>/desc file.
func ParsePacmanDesc(data string) Package {
	p := Package{Manager: "pacman"}
	var key string
	for line := range strings.SplitSeq(strings.ReplaceAll(data, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "%") && strings.HasSuffix(line, "%") {
			key = line
			continue
		}
		if line == "" {
			key = ""
			continue
		}
		switch key {
		case "%NAME%":
			p.Name = line
		case "%VERSION%":
			p.Version = line
		case "%ARCH%":
			p.Arch = line
		case "%BASE%":
			p.SourceName = line
		}
	}
	if p.SourceName == "" {
		p.SourceName = p.Name
	}
	p.SourceVersion = p.Version
	return p
}

// ParsePacmanFiles parses a pacman local "files" entry into absolute paths
// (directories are skipped).
func ParsePacmanFiles(data string) []string {
	var out []string
	in := false
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "%FILES%":
			in = true
		case strings.HasPrefix(line, "%"):
			in = false
		case in && line != "" && !strings.HasSuffix(line, "/"):
			out = append(out, "/"+line)
		}
	}
	return out
}

// rpmQueryFormat is passed to rpm -qa.
const rpmQueryFormat = `%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// ParseRPMQuery parses the output of rpm -qa --queryformat rpmQueryFormat.
func ParseRPMQuery(out string) []Package {
	var pkgs []Package
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 6 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		ver := f[2] + "-" + f[3]
		if f[1] != "" && f[1] != "0" && f[1] != "(none)" {
			ver = f[1] + ":" + ver
		}
		p := Package{Name: f[0], Version: ver, Arch: f[4], Manager: "rpm", SourceVersion: ver}
		p.SourceName = srpmName(f[5])
		if p.SourceName == "" {
			p.SourceName = p.Name
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// srpmName turns "openssl-3.0.7-27.el9.src.rpm" into "openssl".
func srpmName(s string) string {
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".rpm"), ".src")
	s = strings.TrimSuffix(s, ".nosrc")
	for range 2 {
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}

// readOSPackages reads the package database of the host.
func readOSPackages(ctx context.Context, fsys sysx.FS, run sysx.Runner, o host.OS) ([]Package, error) {
	eco := Ecosystem(o)
	var pkgs []Package
	switch {
	case fsys.Exists("/var/lib/dpkg/status"):
		b, err := fsys.ReadFile("/var/lib/dpkg/status")
		if err != nil {
			return nil, err
		}
		pkgs = ParseDpkgStatus(string(b))
		// distroless images and some minimal systems use status.d
		if extra, _ := fsys.Glob("/var/lib/dpkg/status.d/*"); len(extra) > 0 {
			for _, f := range extra {
				if b, err := fsys.ReadFile(f); err == nil {
					pkgs = append(pkgs, ParseDpkgStatus(string(b))...)
				}
			}
		}
	case fsys.Exists("/lib/apk/db/installed"):
		b, err := fsys.ReadFile("/lib/apk/db/installed")
		if err != nil {
			return nil, err
		}
		pkgs, _ = ParseApkInstalled(string(b))
	case fsys.Exists("/var/lib/pacman/local"):
		dirs, err := fsys.Glob("/var/lib/pacman/local/*/desc")
		if err != nil {
			return nil, err
		}
		for _, d := range dirs {
			if b, err := fsys.ReadFile(d); err == nil {
				if p := ParsePacmanDesc(string(b)); p.Name != "" {
					pkgs = append(pkgs, p)
				}
			}
		}
		if res, err := run.Run(ctx, "pacman", "-Qmq"); err == nil && res.ExitCode == 0 {
			foreign := map[string]bool{}
			for _, n := range strings.Fields(string(res.Stdout)) {
				foreign[n] = true
			}
			for i := range pkgs {
				if foreign[pkgs[i].Name] {
					pkgs[i].Origin = "foreign"
				}
			}
		}
	default:
		if _, ok := run.LookPath("rpm"); !ok {
			return nil, fmt.Errorf("no supported package database found (dpkg, rpm, apk, pacman)")
		}
		res, err := run.Run(ctx, "rpm", "-qa", "--queryformat", rpmQueryFormat)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("rpm -qa failed: %s", strings.TrimSpace(string(res.Stderr)))
		}
		pkgs = ParseRPMQuery(string(res.Stdout))
	}
	for i := range pkgs {
		pkgs[i].Ecosystem = eco
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
	return pkgs, nil
}

// readOwners builds the file ownership index for the host.
func readOwners(ctx context.Context, fsys sysx.FS, run sysx.Runner) (*Owners, error) {
	o := &Owners{files: map[string]string{}, Complete: true}
	switch {
	case fsys.Exists("/var/lib/dpkg/info"):
		lists, err := fsys.Glob("/var/lib/dpkg/info/*.list")
		if err != nil {
			return nil, err
		}
		for _, l := range lists {
			name := strings.TrimSuffix(path.Base(l), ".list")
			name, _, _ = strings.Cut(name, ":") // libssl3:amd64
			b, err := fsys.ReadFile(l)
			if err != nil {
				o.Complete = false
				continue
			}
			for line := range strings.SplitSeq(string(b), "\n") {
				if line = strings.TrimSpace(line); line != "" && line != "/." {
					o.files[line] = name
				}
			}
		}
	case fsys.Exists("/lib/apk/db/installed"):
		b, err := fsys.ReadFile("/lib/apk/db/installed")
		if err != nil {
			return nil, err
		}
		_, o.files = ParseApkInstalled(string(b))
	case fsys.Exists("/var/lib/pacman/local"):
		dirs, err := fsys.Glob("/var/lib/pacman/local/*/desc")
		if err != nil {
			return nil, err
		}
		for _, d := range dirs {
			b, err := fsys.ReadFile(d)
			if err != nil {
				o.Complete = false
				continue
			}
			p := ParsePacmanDesc(string(b))
			fb, err := fsys.ReadFile(path.Join(path.Dir(d), "files"))
			if err != nil {
				o.Complete = false
				continue
			}
			for _, f := range ParsePacmanFiles(string(fb)) {
				o.files[f] = p.Name
			}
		}
	default:
		if _, ok := run.LookPath("rpm"); !ok {
			return nil, fmt.Errorf("no supported package database found")
		}
		res, err := run.Run(ctx, "rpm", "-qa", "--queryformat", `[%{FILENAMES}\t%{NAME}\n]`)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			o.Complete = false
		}
		sc := bufio.NewScanner(strings.NewReader(string(res.Stdout)))
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			if f, n, ok := strings.Cut(sc.Text(), "\t"); ok && f != "" {
				o.files[f] = n
			}
		}
	}
	return o, nil
}
