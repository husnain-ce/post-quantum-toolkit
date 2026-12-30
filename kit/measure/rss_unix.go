// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build unix

package main

import (
	"runtime"
	"syscall"
)

func peakRSS() (int64, error) {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return 0, err
	}
	// Darwin already reports bytes. Linux reports KiB.
	peak := int64(usage.Maxrss)
	if runtime.GOOS != "darwin" {
		peak *= 1024
	}
	return peak, nil
}
