// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestMemoryWriteDeadline(t *testing.T) {
	for _, which := range []string{"write", "both"} {
		t.Run(which, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				in, out := newBuffer(), newBuffer()
				a, b := &memConn{in: in, out: out}, &memConn{in: out, out: in}
				defer a.Close()
				defer b.Close()
				set := a.SetWriteDeadline
				if which == "both" {
					set = a.SetDeadline
				}
				expires := time.Now().Add(time.Second)
				if err := set(expires); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Second)
				if n, err := a.Write([]byte("lost")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("expired write returned %d, %v", n, err)
				}
				// The peer's read deadline and the writer's deadline refer
				// to the same buffer but must not change each other.
				b.SetReadDeadline(expires)
				if err := set(time.Time{}); err != nil {
					t.Fatal(err)
				}
				if n, err := a.Write([]byte("ok")); n != 2 || err != nil {
					t.Fatal(n, err)
				}
				buf := make([]byte, 2)
				if _, err := b.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
				b.SetReadDeadline(time.Time{})
				if _, err := io.ReadFull(b, buf); err != nil || string(buf) != "ok" {
					t.Fatal(string(buf), err)
				}
			})
		})
	}
}
