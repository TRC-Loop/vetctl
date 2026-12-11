// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux && !darwin

package canary

import (
	"io/fs"
	"time"
)

func times(fs.FileInfo) (atime, ctime time.Time) { return time.Time{}, time.Time{} }
