// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux && !darwin

package disk

import "errors"

func platformStatfs(string) (fsStat, error) {
	return fsStat{}, errors.New("statfs not supported on this platform")
}
