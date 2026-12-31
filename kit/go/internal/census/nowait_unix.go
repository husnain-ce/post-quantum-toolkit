// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package census

import "syscall"

const noWait = syscall.O_NONBLOCK
