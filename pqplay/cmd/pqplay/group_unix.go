// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// A timeout also ends children that stay in the tool's process group.
// The zero Pgid tells Go to use the child's PID for the group.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
