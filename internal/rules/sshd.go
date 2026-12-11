// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package rules

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// ErrNoSSHD means sshd is not installed.
var ErrNoSSHD = errors.New("sshd is not installed")

// ParseSSHD parses `sshd -T` output into lower case keys and their values.
// Keys that appear several times (hostkey, listenaddress) keep all values.
func ParseSSHD(out string) map[string][]string {
	m := map[string][]string{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, _ := strings.Cut(line, " ")
		k = strings.ToLower(k)
		m[k] = append(m[k], strings.TrimSpace(v))
	}
	return m
}

// SSHD returns the effective sshd configuration from `sshd -T`, once per scan.
func SSHD(ctx context.Context, env *scan.Env) (map[string][]string, error) {
	v, err := env.Memo("rules.sshd", func() (any, error) {
		if _, ok := env.Run.LookPath("sshd"); !ok {
			return nil, ErrNoSSHD
		}
		res, err := env.Run.Run(ctx, "sshd", "-T")
		if err != nil {
			if errors.Is(err, sysx.ErrNotFound) {
				return nil, ErrNoSSHD
			}
			return nil, err
		}
		if res.ExitCode != 0 {
			msg := strings.TrimSpace(string(res.Stderr))
			if msg == "" {
				msg = fmt.Sprintf("exit code %d", res.ExitCode)
			}
			return nil, fmt.Errorf("sshd -T failed: %s", msg)
		}
		return ParseSSHD(string(res.Stdout)), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string][]string), nil
}
