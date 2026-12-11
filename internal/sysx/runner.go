// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package sysx abstracts access to the host: running commands and reading
// files below a root directory, so modules can be tested against fixtures.
package sysx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrNotFound is returned when a command is not installed.
var ErrNotFound = errors.New("command not found")

// Result is the outcome of a command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner runs external commands.
type Runner interface {
	// Run executes name with args. A non-zero exit code is not an error;
	// it is reported in Result.ExitCode. A missing binary returns ErrNotFound.
	Run(ctx context.Context, name string, args ...string) (Result, error)
	// RunEnv is Run with extra environment variables ("KEY=value").
	RunEnv(ctx context.Context, env []string, name string, args ...string) (Result, error)
	// LookPath reports whether a command exists and where.
	LookPath(name string) (string, bool)
}

// ExecRunner runs real commands with a timeout.
type ExecRunner struct {
	Timeout time.Duration
}

func (r ExecRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	return r.RunEnv(ctx, nil, name, args...)
}

func (r ExecRunner) RunEnv(ctx context.Context, env []string, name string, args ...string) (Result, error) {
	path, ok := r.LookPath(name)
	if !ok {
		return Result{ExitCode: -1}, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(append(os.Environ(), "LC_ALL=C", "LANG=C"), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			if ctx.Err() != nil {
				return res, fmt.Errorf("%s: %w", name, ctx.Err())
			}
			return res, nil
		}
		return res, fmt.Errorf("%s: %w", name, err)
	}
	return res, nil
}

var extraBinDirs = []string{"/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/bin", "/bin"}

func (ExecRunner) LookPath(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	if strings.ContainsRune(name, '/') {
		return "", false
	}
	// cron and timers often run with a minimal PATH.
	for _, d := range extraBinDirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}

// FS reads files below a root directory. Root "/" means the live system.
type FS struct {
	Root string
}

// Path maps an absolute host path into the root.
func (f FS) Path(p string) string {
	if f.Root == "" || f.Root == "/" {
		return p
	}
	return filepath.Join(f.Root, p)
}

// Rel maps a path inside the root back to the host path.
func (f FS) Rel(p string) string {
	if f.Root == "" || f.Root == "/" {
		return p
	}
	r, err := filepath.Rel(f.Root, p)
	if err != nil {
		return p
	}
	return "/" + r
}

func (f FS) ReadFile(p string) ([]byte, error)       { return os.ReadFile(f.Path(p)) }
func (f FS) Stat(p string) (fs.FileInfo, error)      { return os.Stat(f.Path(p)) }
func (f FS) Lstat(p string) (fs.FileInfo, error)     { return os.Lstat(f.Path(p)) }
func (f FS) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(f.Path(p)) }
func (f FS) Readlink(p string) (string, error)       { return os.Readlink(f.Path(p)) }
func (f FS) Open(p string) (*os.File, error)         { return os.Open(f.Path(p)) }

// Glob runs filepath.Glob inside the root and returns host paths.
func (f FS) Glob(pattern string) ([]string, error) {
	m, err := filepath.Glob(f.Path(pattern))
	if err != nil {
		return nil, err
	}
	for i := range m {
		m[i] = f.Rel(m[i])
	}
	return m, nil
}

// Exists reports whether p exists.
func (f FS) Exists(p string) bool {
	_, err := os.Lstat(f.Path(p))
	return err == nil
}

// ReadString reads a file and trims surrounding whitespace.
func (f FS) ReadString(p string) (string, error) {
	b, err := f.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}
