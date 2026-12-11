// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package scan

import (
	"context"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// statusRunner shows every external command on the progress line while it
// runs, so a slow "dpkg --verify" or "smartctl" does not look like a hang.
type statusRunner struct {
	sysx.Runner
	sink Sink
}

func (s *statusRunner) Run(ctx context.Context, name string, args ...string) (sysx.Result, error) {
	s.sink.Status(Status{Text: "running " + commandLine(name, args)})
	defer s.sink.Status(Status{})
	return s.Runner.Run(ctx, name, args...)
}

func (s *statusRunner) RunEnv(ctx context.Context, env []string, name string, args ...string) (sysx.Result, error) {
	s.sink.Status(Status{Text: "running " + commandLine(name, args)})
	defer s.sink.Status(Status{})
	return s.Runner.RunEnv(ctx, env, name, args...)
}

// commandLine renders a command for display, cut to a readable length.
func commandLine(name string, args []string) string {
	s := strings.Join(append([]string{name}, args...), " ")
	if len(s) > 60 {
		s = s[:57] + "..."
	}
	return s
}
