// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

// tokenPattern is a kind of secret to look for in history files.
type tokenPattern struct {
	Name     string
	Re       *regexp.Regexp
	Severity finding.Severity
}

var builtinPatterns = []tokenPattern{
	{"AWS access key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), finding.High},
	{"GitHub token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b`), finding.High},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), finding.High},
	{"Slack token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`), finding.High},
	{"Stripe live key", regexp.MustCompile(`\b(sk|rk)_live_[A-Za-z0-9]{20,}\b`), finding.High},
	{"OpenAI or Anthropic API key", regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_\-]{32,}\b`), finding.High},
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), finding.High},
	{"bearer token", regexp.MustCompile(`(?i)authorization:\s*bearer\s+[A-Za-z0-9._\-]{16,}`), finding.Medium},
	{"password argument", regexp.MustCompile(`(?i)(--password[= ]|\s-p\s?['"]?[^\s'"-]{6,}|\bpassword=|\bpasswd=|\bPGPASSWORD=|\bMYSQL_PWD=)\S+`), finding.Medium},
	{"credentials in URL", regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{3,}@[^\s]+`), finding.Medium},
}

// historyHit is one kind of secret found in one file.
type historyHit struct {
	Pattern tokenPattern
	Lines   []int
	Sample  string // masked
}

// compilePatterns returns the built-in patterns plus user patterns from
// secrets.history_patterns. Invalid user patterns are returned as errors.
func compilePatterns(user []string) ([]tokenPattern, []error) {
	out := append([]tokenPattern{}, builtinPatterns...)
	var errs []error
	for i, p := range user {
		re, err := regexp.Compile(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("secrets.history_patterns[%d]: %w", i, err))
			continue
		}
		out = append(out, tokenPattern{Name: "custom pattern " + p, Re: re, Severity: finding.Medium})
	}
	return out, errs
}

// ScanHistory finds secrets in history content, one hit per pattern.
func ScanHistory(data string, patterns []tokenPattern) []historyHit {
	var hits []historyHit
	index := map[string]int{}
	for n, line := range strings.Split(data, "\n") {
		for _, p := range patterns {
			loc := p.Re.FindStringIndex(line)
			if loc == nil {
				continue
			}
			i, ok := index[p.Name]
			if !ok {
				hits = append(hits, historyHit{Pattern: p, Sample: Mask(line[loc[0]:loc[1]])})
				i = len(hits) - 1
				index[p.Name] = i
			}
			hits[i].Lines = append(hits[i].Lines, n+1)
		}
	}
	return hits
}

// Mask keeps a short prefix of a secret and hides the rest.
func Mask(s string) string {
	keep := 4
	if i := strings.IndexAny(s, "=:_-"); i >= 0 && i < 12 {
		keep = i + 1
	}
	if keep > len(s)/2 {
		keep = len(s) / 2
	}
	return s[:keep] + strings.Repeat("*", min(8, len(s)-keep))
}
