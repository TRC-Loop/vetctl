// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package sysx

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// FakeRunner returns canned results, keyed by the full command line
// ("name arg1 arg2"). Use it in tests.
type FakeRunner struct {
	mu       sync.Mutex
	Results  map[string]Result
	Commands map[string]bool // installed commands; nil means all keys' commands
	Calls    []string
}

// NewFake returns an empty FakeRunner.
func NewFake() *FakeRunner {
	return &FakeRunner{Results: map[string]Result{}, Commands: map[string]bool{}}
}

// Set registers stdout for a command line and marks the command installed.
func (f *FakeRunner) Set(cmdline, stdout string) *FakeRunner {
	return f.SetResult(cmdline, Result{Stdout: []byte(stdout)})
}

// SetResult registers a full result for a command line.
func (f *FakeRunner) SetResult(cmdline string, r Result) *FakeRunner {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Results[cmdline] = r
	name, _, _ := strings.Cut(cmdline, " ")
	f.Commands[name] = true
	return f
}

func (f *FakeRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	return f.RunEnv(ctx, nil, name, args...)
}

func (f *FakeRunner) RunEnv(_ context.Context, _ []string, name string, args ...string) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(append([]string{name}, args...), " ")
	f.Calls = append(f.Calls, line)
	if r, ok := f.Results[line]; ok {
		return r, nil
	}
	if !f.Commands[name] {
		return Result{ExitCode: -1}, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	return Result{ExitCode: 1, Stderr: []byte("fake: no result for " + line)}, nil
}

func (f *FakeRunner) LookPath(name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Commands[name] {
		return "/usr/bin/" + name, true
	}
	return "", false
}
