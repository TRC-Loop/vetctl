// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package exitcode maps scan results and errors to process exit codes.
//
// In the default "severity" mode:
//
//	0  clean
//	1  low or medium findings
//	2  high findings
//	3  critical findings
//	4  runtime error
//	5  invalid usage (unknown flag, bad argument)
//	6  permission denied (e.g. scan not run as root)
//	7  not found (unknown finding ID, no scans yet)
//	130, 143  interrupted by SIGINT or SIGTERM
//
// In "findings" mode: 0 no findings, 1 findings, 2 any error.
// In "errors" mode: 0 unless an error occurred (codes 4 to 7 as above).
package exitcode

import (
	"errors"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

const (
	Clean       = 0
	Runtime     = 4
	Usage       = 5
	Permission  = 6
	NotFound    = 7
	Interrupted = 130
	Terminated  = 143
)

// Error is an error with an exit code, a machine readable code and an
// optional command that fixes it.
type Error struct {
	Exit    int
	Code    string // e.g. NOT_FOUND
	Message string
	Run     string // command that fixes the problem, if any
	Err     error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.Err }

// New builds an Error.
func New(exit int, code, msg, run string) *Error {
	return &Error{Exit: exit, Code: code, Message: msg, Run: run}
}

// Wrap attaches an exit code to err.
func Wrap(exit int, code string, err error, run string) *Error {
	return &Error{Exit: exit, Code: code, Err: err, Run: run}
}

// Of returns the exit code for err in the given mode.
func Of(err error, mode string) int {
	if err == nil {
		return Clean
	}
	code := Runtime
	var e *Error
	if errors.As(err, &e) {
		code = e.Exit
	}
	if code == Interrupted || code == Terminated {
		return code
	}
	if mode == "findings" {
		return 2
	}
	return code
}

// ForScan returns the exit code for a finished scan with max severity sev
// and any active findings.
func ForScan(mode string, sev finding.Severity) int {
	switch mode {
	case "findings":
		if sev > finding.None {
			return 1
		}
		return 0
	case "errors":
		return 0
	}
	switch sev {
	case finding.Critical:
		return 3
	case finding.High:
		return 2
	case finding.Low, finding.Medium:
		return 1
	}
	return 0
}
