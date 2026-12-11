// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Command vetctl is a lightweight Linux server health and security agent.
package main

import (
	"os"

	"github.com/TRC-Loop/vetctl/cmd"
)

func main() {
	os.Exit(cmd.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
