// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package packaging holds files shipped with vetctl. ExampleConfig is the
// fully commented config.toml that "vetctl config init" writes.
package packaging

import _ "embed"

// ExampleConfig is packaging/config.toml: every option, commented out, with
// its default value and an explanation.
//
//go:embed config.toml
var ExampleConfig []byte
