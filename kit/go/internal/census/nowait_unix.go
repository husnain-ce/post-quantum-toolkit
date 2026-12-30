// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build unix

package census

import "syscall"

const noWait = syscall.O_NONBLOCK
