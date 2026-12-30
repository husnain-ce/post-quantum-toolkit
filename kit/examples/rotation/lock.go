// SPDX-License-Identifier: Apache-2.0 OR MIT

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
