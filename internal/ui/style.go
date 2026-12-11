// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package ui renders terminal output: the live log, the progress bar and
// the final findings list. Color is only an enhancement: every status is
// also written out as a word.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

// ColorMode is auto, always or never.
type ColorMode string

const (
	ColorAuto   ColorMode = "auto"
	ColorAlways ColorMode = "always"
	ColorNever  ColorMode = "never"
)

// ParseColorMode validates a --color value.
func ParseColorMode(s string) (ColorMode, error) {
	switch ColorMode(s) {
	case ColorAuto, ColorAlways, ColorNever:
		return ColorMode(s), nil
	}
	return "", fmt.Errorf("invalid --color %q (want auto, always or never)", s)
}

// IsTerminal reports whether w is an interactive terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// UseColor decides whether to color output written to w.
func UseColor(mode ColorMode, w io.Writer) bool {
	switch mode {
	case ColorAlways:
		return true
	case ColorNever:
		return false
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return IsTerminal(w)
}

// Width returns the terminal width of w, or fallback.
func Width(w io.Writer, fallback int) int {
	if f, ok := w.(*os.File); ok {
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
			return cols
		}
	}
	return fallback
}

// Style applies ANSI styles when enabled.
type Style struct{ On bool }

const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[2m"
	red     = "\x1b[31m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	blue    = "\x1b[34m"
	magenta = "\x1b[35m"
	cyan    = "\x1b[36m"
	accent  = "\x1b[38;5;208m" // the vetctl orange
)

func (s Style) wrap(code, text string) string {
	if !s.On || text == "" {
		return text
	}
	return code + text + reset
}

func (s Style) Bold(t string) string { return s.wrap(bold, t) }
func (s Style) Dim(t string) string  { return s.wrap(dim, t) }
func (s Style) Red(t string) string  { return s.wrap(red, t) }
func (s Style) Green(t string) string {
	return s.wrap(green, t)
}
func (s Style) Yellow(t string) string { return s.wrap(yellow, t) }
func (s Style) Cyan(t string) string   { return s.wrap(cyan, t) }
func (s Style) Blue(t string) string   { return s.wrap(blue, t) }

// Accent uses the vetctl brand orange.
func (s Style) Accent(t string) string { return s.wrap(accent, t) }

// Severity renders a severity word padded to width, colored.
func (s Style) Severity(sev finding.Severity, width int) string {
	text := fmt.Sprintf("%-*s", width, sev.Upper())
	switch sev {
	case finding.Critical:
		return s.wrap(bold+magenta, text)
	case finding.High:
		return s.wrap(bold+red, text)
	case finding.Medium:
		return s.wrap(yellow, text)
	case finding.Low:
		return s.wrap(cyan, text)
	}
	return text
}

// Pad pads plain text to width.
func Pad(text string, width int) string {
	if n := width - len(text); n > 0 {
		return text + strings.Repeat(" ", n)
	}
	return text
}
