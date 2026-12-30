// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build !unix

package main

import "os/exec"

// Without process groups, a timeout ends the tool itself and not the
// programs it started.
func ownGroup(*exec.Cmd) {}
