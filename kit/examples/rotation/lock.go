// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && (!solaris || illumos)

package main

import (
	"os"
	"syscall"
)

const hasDirectoryLock = true

func lockArchive(dir *os.File) error {
	return syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
