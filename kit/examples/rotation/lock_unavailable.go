// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build windows || (solaris && !illumos)

package main

import (
	"errors"
	"fmt"
	"os"
)

const hasDirectoryLock = false

// A lock file that survives a crash would change the recovery procedure.
// Stop before inspecting or replacing any archive entry.
func lockArchive(*os.File) error {
	return fmt.Errorf("rotation needs a directory lock on this system: %w", errors.ErrUnsupported)
}
