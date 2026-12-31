// SPDX-License-Identifier: AGPL-3.0-only

//go:build !unix

package main

import "os/exec"

// Without process groups, a timeout ends the tool itself and not the
// programs it started.
func ownGroup(*exec.Cmd) {}
