// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux

package watcher

import (
	"context"
	"errors"
)

func (w *Watcher) watchFiles(context.Context) error {
	return errors.New("file watching needs Linux inotify")
}
