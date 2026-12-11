// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TRC-Loop/vetctl/internal/fswalk"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// maxLockFile is the largest lock file read.
const maxLockFile = 32 << 20

// lockFileNames are the files AppDependencies parses.
var lockFileNames = map[string]bool{
	"go.sum":            true,
	"go.mod":            true,
	"package-lock.json": true,
	"requirements.txt":  true,
	"Cargo.lock":        true,
}

// skipDirNames are directories never searched for lock files: dependency
// trees of other projects, VCS data, build output and test fixtures.
var skipDirNames = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "target": true,
	"__pycache__": true, ".cache": true, "testdata": true, "fixtures": true,
	".github": true, ".npm": true, ".nvm": true, ".rustup": true,
	".oh-my-zsh": true, ".vscode-server": true, ".cursor-server": true,
	".m2": true, ".gradle": true, "snap": true,
}

// skipDirPaths are path fragments of tool and package caches. Lock files in
// them belong to tools (an IDE's bundled eslint, an editor plugin, the Go
// module cache), not to software the admin deploys, and cannot be fixed by
// upgrading anything on the server.
var skipDirPaths = []string{
	"/go/pkg/mod", "/.local/share/", "/.cargo/registry", "/.cargo/git",
	"/.local/lib/python", "/.pyenv/", "/.nvm/",
}

func skipDepDir(p, name string) bool {
	if skipDirNames[name] {
		return true
	}
	p += "/"
	for _, frag := range skipDirPaths {
		if strings.Contains(p, frag) {
			return true
		}
	}
	return false
}

// IsLockFile reports whether a base name is a supported lock file.
func IsLockFile(name string) bool { return lockFileNames[name] }

func scanAppDependencies(ctx context.Context, env *scan.Env) ([]Dependency, error) {
	w, err := fswalk.FromEnv(env)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	err = w.Walk(ctx, func(p string, d fs.DirEntry) error {
		if d.IsDir() {
			if skipDepDir(p, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !IsLockFile(d.Name()) {
			return nil
		}
		f, err := env.FS.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxLockFile))
		if err == nil {
			files[p] = b
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ParseLockFiles(files), nil
}

// ParseLockFiles parses a set of lock files keyed by path. A go.mod next to
// a go.sum takes precedence, because go.sum also lists versions that are
// not in the build.
func ParseLockFiles(files map[string][]byte) []Dependency {
	var out []Dependency
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		data := files[p]
		dir, name := path.Split(p)
		switch name {
		case "go.mod":
			out = append(out, ParseGoMod(string(data), p)...)
		case "go.sum":
			if _, ok := files[dir+"go.mod"]; ok {
				continue
			}
			out = append(out, ParseGoSum(string(data), p)...)
		case "package-lock.json":
			out = append(out, ParsePackageLock(data, p)...)
		case "requirements.txt":
			out = append(out, ParseRequirements(string(data), p)...)
		case "Cargo.lock":
			out = append(out, ParseCargoLock(data, p)...)
		}
	}
	return out
}

// ParseGoMod returns the require directives of a go.mod file.
func ParseGoMod(data, file string) []Dependency {
	var out []Dependency
	inBlock := false
	for line := range strings.SplitSeq(data, "\n") {
		line, _, _ = strings.Cut(line, "//")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "require ("):
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		case !inBlock:
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[1], "v") {
			out = append(out, Dependency{Name: f[0], Version: f[1], Ecosystem: "Go", File: file})
		}
	}
	return out
}

// ParseGoSum returns the highest version of each module in a go.sum.
func ParseGoSum(data, file string) []Dependency {
	best := map[string]string{}
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasSuffix(f[1], "/go.mod") {
			continue
		}
		if cur, ok := best[f[0]]; !ok || compareSemver(f[1], cur) > 0 {
			best[f[0]] = f[1]
		}
	}
	out := make([]Dependency, 0, len(best))
	for n, v := range best {
		out = append(out, Dependency{Name: n, Version: v, Ecosystem: "Go", File: file})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ParsePackageLock parses npm package-lock.json (lockfileVersion 1, 2 and 3).
func ParsePackageLock(data []byte, file string) []Dependency {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Dependency
	add := func(name, ver string) {
		if name == "" || ver == "" || strings.ContainsAny(ver, ":/") {
			return // git, file and link dependencies have no registry version
		}
		key := name + "@" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Dependency{Name: name, Version: ver, Ecosystem: "npm", File: file})
	}
	if len(lock.Packages) > 0 {
		for k, p := range lock.Packages {
			if k == "" || p.Link {
				continue
			}
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 {
				continue // workspace package
			}
			name := k[i+len("node_modules/"):]
			if p.Name != "" {
				name = p.Name
			}
			add(name, p.Version)
		}
	} else {
		var walk func(map[string]npmV1Dep)
		walk = func(deps map[string]npmV1Dep) {
			for n, d := range deps {
				add(n, d.Version)
				walk(d.Dependencies)
			}
		}
		walk(lock.Dependencies)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// ParseRequirements parses pinned (==) entries of a pip requirements file.
func ParseRequirements(data, file string) []Dependency {
	var out []Dependency
	for line := range strings.SplitSeq(data, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line, _, _ = strings.Cut(line, ";") // environment markers
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\\"))
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		name, ver, ok := strings.Cut(line, "==")
		if !ok {
			continue
		}
		ver = strings.TrimPrefix(ver, "=") // ===
		ver, _, _ = strings.Cut(strings.TrimSpace(ver), " ")
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		name = normalizePyPI(strings.TrimSpace(name))
		if name == "" || ver == "" || strings.ContainsAny(ver, "*,") {
			continue
		}
		out = append(out, Dependency{Name: name, Version: ver, Ecosystem: "PyPI", File: file})
	}
	return out
}

// normalizePyPI applies PEP 503 name normalization.
func normalizePyPI(n string) string {
	n = strings.ToLower(n)
	var b strings.Builder
	prevSep := false
	for _, c := range n {
		if c == '-' || c == '_' || c == '.' {
			if !prevSep {
				b.WriteByte('-')
			}
			prevSep = true
			continue
		}
		prevSep = false
		b.WriteRune(c)
	}
	return b.String()
}

// ParseCargoLock parses registry packages from a Cargo.lock.
func ParseCargoLock(data []byte, file string) []Dependency {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil
	}
	var out []Dependency
	for _, p := range lock.Package {
		if !strings.HasPrefix(p.Source, "registry+") && !strings.HasPrefix(p.Source, "sparse+") {
			continue // workspace members and git dependencies
		}
		out = append(out, Dependency{Name: p.Name, Version: p.Version, Ecosystem: "crates.io", File: file})
	}
	return out
}
