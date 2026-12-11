// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Command gendocs writes the CLI reference pages to docs/cli.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TRC-Loop/vetctl/cmd"
)

func main() {
	dir := "docs/cli"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	if err := cmd.GenMarkdown(dir); err != nil {
		fmt.Fprintln(os.Stderr, "gendocs:", err)
		os.Exit(1)
	}
	if err := cmd.GenConfigReference(filepath.Join(dir, "..", "reference", "configuration.md")); err != nil {
		fmt.Fprintln(os.Stderr, "gendocs:", err)
		os.Exit(1)
	}
}
