// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux

package privdrop

// To is a no-op outside Linux.
func To(name string) (string, error) { return "privilege drop is only supported on Linux", nil }
