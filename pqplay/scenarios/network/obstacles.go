// SPDX-License-Identifier: Apache-2.0 OR MIT

package network

import (
	"bytes"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type obstacle func(play.Handler) play.Handler

// Count arrivals at the handler, including connections that never speak TLS.
// Only the choice of destination is serialised, never the handshake.
func route(useOther func(uint64) bool, other play.Handler) obstacle {
	return func(next play.Handler) play.Handler {
		var count atomic.Uint64
		return play.HandlerFunc(func(c net.Conn) {
			if useOther(count.Add(1)) {
				other.Serve(c)
				return
			}
			next.Serve(c)
		})
	}
}

// A fixed window starts with an admission. Refusals do not extend it.
func limit(n int, window time.Duration, refused play.Handler) obstacle {
	return func(next play.Handler) play.Handler {
		var mu sync.Mutex
		var end time.Time
		var used int
		return play.HandlerFunc(func(c net.Conn) {
			mu.Lock()
			now := time.Now()
			if !now.Before(end) {
				end, used = now.Add(window), 0
			}
			h := refused
			if used < n {
				used++
				h = next
			}
			mu.Unlock()
			h.Serve(c)
		})
	}
}

var closeNow = play.HandlerFunc(func(net.Conn) {})

// Wait for the client to give up, with a bound even if it keeps writing.
func silence(d time.Duration) play.Handler {
	return play.HandlerFunc(func(c net.Conn) {
		c.SetReadDeadline(time.Now().Add(d))
		io.Copy(io.Discard, c)
	})
}

// TLS has no dedicated "try later" alert. A busy endpoint sends fatal
// internal_error (RFC 8446 section 6.2) after consuming the client's flight.
var busy = onHello(func([]byte) play.Handler {
	return play.HandlerFunc(func(c net.Conn) {
		c.Write([]byte{21, 3, 3, 0, 2, 2, 80})
	})
})

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Start the pause when the hello arrives. Buffer input during the pause
// so a client close or a lab shutdown wakes the handler immediately.
func delayOver(max int, d time.Duration) obstacle {
	return func(next play.Handler) play.Handler {
		delayed := play.HandlerFunc(func(c net.Conn) {
			var pending bytes.Buffer
			until := time.Now().Add(d)
			if c.SetReadDeadline(until) != nil {
				return
			}
			_, err := io.CopyN(&pending, c, 1<<17)
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
			c.SetReadDeadline(until.Add(30 * time.Second))
			next.Serve(&replayConn{c, io.MultiReader(&pending, c)})
		})
		return over(max, delayed)(next)
	}
}

// Inspect a whole ClientHello, independent of TCP writes and TLS record
// boundaries. Keep the original records for crypto/tls. Non-empty records
// and a bounded message also bound the space used by the record headers.
func onHello(choose func([]byte) play.Handler) play.Handler {
	return play.HandlerFunc(func(c net.Conn) {
		var wire bytes.Buffer
		in := io.TeeReader(c, &wire)
		var msg []byte
		for {
			var header [5]byte
			if _, err := io.ReadFull(in, header[:]); err != nil || header[0] != 22 {
				return
			}
			n := int(binary.BigEndian.Uint16(header[3:]))
			if n == 0 || n > 1<<14 || len(msg)+n > 1<<16 {
				return
			}
			start := len(msg)
			msg = append(msg, make([]byte, n)...)
			if _, err := io.ReadFull(in, msg[start:]); err != nil || msg[0] != 1 {
				return
			}
			if len(msg) < 4 {
				continue
			}
			size := 4 + (int(msg[1]) << 16) + (int(msg[2]) << 8) + int(msg[3])
			if len(msg) >= size {
				choose(msg[:size]).Serve(&replayConn{c, io.MultiReader(&wire, c)})
				return
			}
		}
	})
}

func over(max int, large play.Handler) obstacle {
	return func(next play.Handler) play.Handler {
		return onHello(func(hello []byte) play.Handler {
			if len(hello) > max {
				return large
			}
			return next
		})
	}
}

// Go normally requests a missing hybrid share. That would distinguish the
// twins with a short list-only hello. The hybrid member instead negotiates
// the hybrid only when offered a complete share up front. crypto/tls still
// validates the message and all key material.
func offersHybrid(hello cryptobyte.String) bool {
	var skip, extensions cryptobyte.String
	if !hello.Skip(4+2+32) || !hello.ReadUint8LengthPrefixed(&skip) ||
		!hello.ReadUint16LengthPrefixed(&skip) || !hello.ReadUint8LengthPrefixed(&skip) ||
		!hello.ReadUint16LengthPrefixed(&extensions) {
		return false
	}
	for !extensions.Empty() {
		var id uint16
		var data, shares cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&data) {
			return false
		}
		if id != 51 || !data.ReadUint16LengthPrefixed(&shares) { // key_share
			continue
		}
		for !shares.Empty() {
			var group uint16
			var share cryptobyte.String
			if !shares.ReadUint16(&group) || !shares.ReadUint16LengthPrefixed(&share) {
				return false
			}
			if tls.CurveID(group) == tls.X25519MLKEM768 && len(share) == mlkem.EncapsulationKeySize768+32 {
				return true
			}
		}
	}
	return false
}
