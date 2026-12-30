// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"syscall"
	"unsafe"
)

func peakRSS() (int64, error) {
	// The Go heap alone would miss the runtime and other resident pages.
	// In PROCESS_MEMORY_COUNTERS the peak working set is the first of
	// eight SIZE_T fields after two DWORDs. Windows reports bytes.
	var counters struct {
		size, faults uint32
		peak         uintptr
		rest         [7]uintptr
	}
	counters.size = uint32(unsafe.Sizeof(counters))
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	info := syscall.NewLazyDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")
	if err := info.Find(); err != nil {
		return 0, err
	}
	ok, _, err := info.Call(uintptr(process), uintptr(unsafe.Pointer(&counters)), uintptr(counters.size))
	if ok == 0 {
		return 0, err
	}
	return int64(counters.peak), nil
}
