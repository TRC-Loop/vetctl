// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import "github.com/TRC-Loop/vetctl/internal/exitcode"

func notYet(name string) error {
	return exitcode.New(exitcode.Runtime, "NOT_IMPLEMENTED", name+" is not implemented yet", "")
}
