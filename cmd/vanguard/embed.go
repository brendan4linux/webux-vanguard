// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import "embed"

// dist is populated by `make web` (copied from web/dist). The all: prefix
// lets the build succeed with only .gitkeep present.
//
//go:embed all:dist
var webFS embed.FS
