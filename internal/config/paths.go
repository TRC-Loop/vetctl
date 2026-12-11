// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ParsePathList parses a paths file: one path per line or several separated
// by ";". Blank entries and lines starting with "#" are ignored.
func ParsePathList(data string) []string {
	var out []string
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for p := range strings.SplitSeq(line, ";") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, filepath.Clean(p))
			}
		}
	}
	return out
}

// ScanPaths returns the shallow filesystem scope: configured paths, extra
// paths and the paths file, de-duplicated and in order.
func (f Filesystem) ScanPaths() ([]string, error) {
	all := append(append([]string{}, f.Paths...), f.ExtraPaths...)
	if f.PathsFile != "" {
		data, err := os.ReadFile(f.PathsFile)
		if err != nil {
			return nil, fmt.Errorf("filesystem.paths_file: %w", err)
		}
		all = append(all, ParsePathList(string(data))...)
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range all {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || p == "." || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}
