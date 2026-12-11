// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package fswalk walks the configured filesystem scope once per scan and
// indexes the files other modules care about: SUID/SGID binaries,
// world-writable files, secret candidates, shell histories and executables.
package fswalk

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Entry is one indexed file.
type Entry struct {
	Path    string      `json:"path"`
	Mode    fs.FileMode `json:"mode"`
	UID     uint32      `json:"uid"`
	GID     uint32      `json:"gid"`
	Size    int64       `json:"size"`
	ModTime time.Time   `json:"mtime"`
}

// WorldReadable reports whether others may read the file.
func (e Entry) WorldReadable() bool { return e.Mode.Perm()&0o004 != 0 }

// GroupReadable reports whether the group may read the file.
func (e Entry) GroupReadable() bool { return e.Mode.Perm()&0o040 != 0 }

// Index holds the interesting files found in one walk.
type Index struct {
	Roots         []string
	Deep          bool
	Files         int
	SUID          []Entry // setuid or setgid regular files
	WorldWritable []Entry // regular files writable by others (sticky dirs excluded)
	Secrets       []Entry // .env, private keys, credential files
	Histories     []Entry // shell and REPL history files
	Executables   []Entry // regular files with an exec bit
	SSHDirs       []string
	Errors        []error
}

// Walker walks a set of roots with exclusions.
type Walker struct {
	FS           sysx.FS
	Roots        []string
	ExcludePaths []string
	ExcludeNames []string
	MaxDepth     int
	// SkipPrefixes are mount points to skip (computed from excluded fstypes).
	SkipPrefixes []string
}

var secretNames = []string{
	".env", ".env.*", "*.env",
	"*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
	"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
	".netrc", ".pgpass", ".my.cnf", ".git-credentials", ".npmrc", ".pypirc",
	"credentials", "credentials.json", "secrets.yml", "secrets.yaml", "secrets.json",
	"wp-config.php", "*.kdbx",
}

var historyNames = []string{
	".bash_history", ".zsh_history", ".sh_history", ".ash_history", "fish_history",
	".python_history", ".mysql_history", ".psql_history", ".node_repl_history",
	".sqlite_history", ".rediscli_history", ".lesshst",
}

func matchAny(name string, patterns []string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// IsSecretName reports whether a file name looks like it holds secrets.
func IsSecretName(name string) bool {
	if strings.HasSuffix(name, ".pub") || name == ".env.example" || name == ".env.sample" || name == ".env.dist" {
		return false
	}
	return matchAny(name, secretNames)
}

// IsHistoryName reports whether a file name is a shell or REPL history.
func IsHistoryName(name string) bool { return matchAny(name, historyNames) }

// FromEnv builds the walker for the current scan: shallow scope by default,
// the whole filesystem minus exclusions with --fs-deep.
func FromEnv(env *scan.Env) (*Walker, error) {
	cfg := env.Config.Filesystem
	w := &Walker{FS: env.FS, MaxDepth: cfg.MaxDepth, ExcludePaths: cfg.Exclude}
	if env.Opts.FSDeep {
		w.Roots = []string{"/"}
		w.MaxDepth = 0
		w.ExcludePaths = append(slices.Clone(w.ExcludePaths), cfg.Deep.ExcludePaths...)
		w.ExcludeNames = cfg.Deep.ExcludeNames
		mounts, _ := ReadMounts(env.FS)
		for _, m := range mounts {
			if m.Point != "/" && matchAny(m.FSType, cfg.Deep.ExcludeFSTypes) {
				w.SkipPrefixes = append(w.SkipPrefixes, m.Point)
			}
		}
		return w, nil
	}
	roots, err := cfg.ScanPaths()
	if err != nil {
		return nil, err
	}
	w.Roots = roots
	return w, nil
}

// Shared returns the scan wide index, walking the filesystem on first use.
func Shared(ctx context.Context, env *scan.Env) (*Index, error) {
	v, err := env.Memo("fswalk.index", func() (any, error) {
		w, err := FromEnv(env)
		if err != nil {
			return nil, err
		}
		return w.Index(ctx)
	})
	if err != nil {
		return nil, err
	}
	return v.(*Index), nil
}

func under(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, strings.TrimSuffix(prefix, "/")+"/")
}

func (w *Walker) excluded(p, name string) bool {
	for _, x := range w.ExcludePaths {
		if under(p, filepath.Clean(x)) {
			return true
		}
	}
	for _, x := range w.SkipPrefixes {
		if under(p, x) {
			return true
		}
	}
	return name != "" && matchAny(name, w.ExcludeNames)
}

// Walk calls fn for every file and directory below the roots. Roots that
// are nested in other roots are walked once.
func (w *Walker) Walk(ctx context.Context, fn func(p string, d fs.DirEntry) error) error {
	roots := slices.Clone(w.Roots)
	slices.Sort(roots)
	var top []string
	for _, r := range roots {
		if len(top) > 0 && under(r, top[len(top)-1]) {
			continue
		}
		top = append(top, r)
	}
	for _, root := range top {
		real := w.FS.Path(root)
		if _, err := os.Lstat(real); err != nil {
			continue
		}
		base := strings.Count(filepath.Clean(real), string(os.PathSeparator))
		err := filepath.WalkDir(real, func(rp string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			hp := w.FS.Rel(rp)
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if w.excluded(hp, d.Name()) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() && w.MaxDepth > 0 && strings.Count(rp, string(os.PathSeparator))-base >= w.MaxDepth {
				return fs.SkipDir
			}
			return fn(hp, d)
		})
		if err != nil && !errors.Is(err, fs.SkipAll) {
			return err
		}
	}
	return nil
}

// Index walks the scope and returns the index.
func (w *Walker) Index(ctx context.Context) (*Index, error) {
	idx := &Index{Roots: w.Roots, Deep: len(w.Roots) == 1 && w.Roots[0] == "/"}
	err := w.Walk(ctx, func(p string, d fs.DirEntry) error {
		name := d.Name()
		if d.IsDir() {
			if name == ".ssh" {
				idx.SSHDirs = append(idx.SSHDirs, p)
			}
			if name == "node_modules" || name == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		idx.Files++
		info, err := d.Info()
		if err != nil {
			return nil
		}
		e := Entry{Path: p, Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime()}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			e.UID, e.GID = st.Uid, st.Gid
		}
		m := info.Mode()
		if m&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
			idx.SUID = append(idx.SUID, e)
		}
		if m.Perm()&0o002 != 0 {
			idx.WorldWritable = append(idx.WorldWritable, e)
		}
		if m.Perm()&0o111 != 0 {
			idx.Executables = append(idx.Executables, e)
		}
		switch {
		case IsHistoryName(name):
			idx.Histories = append(idx.Histories, e)
		case IsSecretName(name):
			idx.Secrets = append(idx.Secrets, e)
		}
		return nil
	})
	return idx, err
}

// Mount is one line of /proc/mounts.
type Mount struct {
	Device  string
	Point   string
	FSType  string
	Options []string
}

// ReadMounts parses /proc/mounts (falling back to /etc/mtab).
func ReadMounts(fsys sysx.FS) ([]Mount, error) {
	f, err := fsys.Open("/proc/mounts")
	if err != nil {
		if f, err = fsys.Open("/etc/mtab"); err != nil {
			return nil, err
		}
	}
	defer f.Close()
	return ParseMounts(bufio.NewScanner(f)), nil
}

// ParseMounts parses mount lines.
func ParseMounts(sc *bufio.Scanner) []Mount {
	var out []Mount
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		out = append(out, Mount{
			Device:  unescape(fields[0]),
			Point:   unescape(fields[1]),
			FSType:  fields[2],
			Options: strings.Split(fields[3], ","),
		})
	}
	return out
}

// unescape decodes the octal escapes (\040 for space) used in /proc/mounts.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			v := 0
			ok := true
			for _, c := range s[i+1 : i+4] {
				if c < '0' || c > '7' {
					ok = false
					break
				}
				v = v*8 + int(c-'0')
			}
			if ok {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
