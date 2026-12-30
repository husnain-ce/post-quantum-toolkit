// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build !darwin && !linux

package service

import (
	"errors"
	"net"
)

// Listen refuses. The rules for who may open a socket were worked out for macOS
// and Linux only.
func Listen(string) (net.Listener, error) {
	return nil, errors.New("hfc serve works on macOS and Linux only")
}
