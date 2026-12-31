// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

// Only the front needs to distinguish a listed group from a share.
// crypto/tls checks the full, unmodified transcript on every working path.
type hello struct {
	random                  []byte
	version                 uint16
	suites                  []uint16
	signatures              []tls.SignatureScheme
	ems                     bool
	groups, shares          []tls.CurveID
	sessionID               []byte
	suite                   uint16 // a TLS 1.3 suite the client offered
	tls13, keyShare, grease bool
}

func (h hello) lists(g tls.CurveID) bool { return slices.Contains(h.groups, g) }
func (h hello) sent(g tls.CurveID) bool  { return slices.Contains(h.shares, g) }

var errHello = errors.New("invalid ClientHello")

// readHello accepts a handshake split at any record boundary, including
// within its four-byte header. Bound the message as crypto/tls does and
// require every handshake record to make progress.
func readHello(r io.Reader, afterRetry bool) (hello, error) {
	var msg []byte
	var header [5]byte
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return hello{}, err
		}
		n := int(binary.BigEndian.Uint16(header[3:]))
		if afterRetry && len(msg) == 0 && header[0] == 20 && n == 1 {
			// A compatibility ChangeCipherSpec may precede the reply.
			afterRetry = false
			var ccs [1]byte
			if _, err := io.ReadFull(r, ccs[:]); err != nil || ccs[0] != 1 {
				return hello{}, errHello
			}
			continue
		}
		if header[0] != 22 || n == 0 || n > 1<<14 || len(msg)+n > (1<<16)+4 {
			return hello{}, errHello
		}
		start := len(msg)
		msg = append(msg, make([]byte, n)...)
		if _, err := io.ReadFull(r, msg[start:]); err != nil {
			return hello{}, err
		}
		if len(msg) < 4 {
			continue
		}
		size := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if msg[0] != 1 || size > 1<<16 || len(msg) > size+4 {
			return hello{}, errHello
		}
		if len(msg) == size+4 {
			return parseHello(msg[4:])
		}
	}
}

// RFC 8701 reserves 0x0a0a, 0x1a1a, ... 0xfafa.
func isGREASE(v uint16) bool { return byte(v>>8) == byte(v) && v&15 == 10 }

func parseHello(body cryptobyte.String) (hello, error) {
	var h hello
	var session, suites, compression, extensions cryptobyte.String
	if !body.ReadUint16(&h.version) || !body.ReadBytes(&h.random, 32) || !body.ReadUint8LengthPrefixed(&session) || len(session) > 32 ||
		!body.ReadUint16LengthPrefixed(&suites) || suites.Empty() ||
		!body.ReadUint8LengthPrefixed(&compression) || compression.Empty() {
		return hello{}, errHello
	}
	h.sessionID = session
	for !suites.Empty() {
		var s uint16
		if !suites.ReadUint16(&s) {
			return hello{}, errHello
		}
		h.suites = append(h.suites, s)
		h.grease = h.grease || isGREASE(s)
		switch s {
		case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
			if h.suite == 0 {
				h.suite = s
			}
		}
	}
	if body.Empty() { // pre-TLS 1.3
		return h, nil
	}
	if !body.ReadUint16LengthPrefixed(&extensions) || !body.Empty() {
		return hello{}, errHello
	}
	for !extensions.Empty() {
		var id uint16
		var data, list cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&data) {
			return hello{}, errHello
		}
		h.grease = h.grease || isGREASE(id)
		switch id {
		case 23: // extended_master_secret
			h.ems = data.Empty()
			continue
		case 43: // supported_versions
			if !data.ReadUint8LengthPrefixed(&list) {
				return hello{}, errHello
			}
		case 10, 13, 51: // supported_groups, signature_algorithms, key_share
			if !data.ReadUint16LengthPrefixed(&list) {
				return hello{}, errHello
			}
			if id == 51 {
				h.keyShare = true // even an empty vector invites a retry
			}
		default:
			continue
		}
		if !data.Empty() {
			return hello{}, errHello
		}
		for !list.Empty() {
			var v uint16
			if !list.ReadUint16(&v) {
				return hello{}, errHello
			}
			h.grease = h.grease || isGREASE(v)
			switch id {
			case 43:
				h.tls13 = h.tls13 || v == tls.VersionTLS13
			case 13:
				h.signatures = append(h.signatures, tls.SignatureScheme(v))
			case 10:
				h.groups = append(h.groups, tls.CurveID(v))
			case 51:
				var share cryptobyte.String
				if !list.ReadUint16LengthPrefixed(&share) || share.Empty() {
					return hello{}, errHello
				}
				h.shares = append(h.shares, tls.CurveID(v))
			}
		}
	}
	return h, nil
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c replayConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// The front reads only the initial message. Replay the original records,
// including their headers, when handing the connection to crypto/tls.
func front(route func(net.Conn, *tls.Config, hello) bool) serveFunc {
	return func(c net.Conn, cfg *tls.Config) {
		var saved bytes.Buffer
		h, err := readHello(io.TeeReader(c, &saved), false)
		if err != nil {
			return
		}
		local := cfg.Clone()
		if route(c, local, h) {
			handshake(replayConn{c, io.MultiReader(&saved, c)}, local)
		}
	}
}

func refuse(c net.Conn) {
	// Fatal handshake_failure, RFC 8446 section 6.
	c.Write([]byte{21, 3, 3, 0, 2, 2, 40})
}

// retryMessage is a TLS 1.3 HelloRetryRequest (RFC 8446 sections 4.1.3
// and 4.1.4). Echo the client's session ID and use a mutually offered suite.
func retryMessage(h hello, group tls.CurveID) []byte {
	var b cryptobyte.Builder
	b.AddUint8(22)
	b.AddUint16(tls.VersionTLS12)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(2)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.VersionTLS12)
			b.AddBytes([]byte{
				0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
				0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
				0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
				0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
			})
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(h.sessionID) })
			b.AddUint16(h.suite)
			b.AddUint8(0)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(43) // supported_versions
				b.AddUint16(2)
				b.AddUint16(tls.VersionTLS13)
				b.AddUint16(51) // key_share
				b.AddUint16(2)
				b.AddUint16(uint16(group))
			})
		})
	})
	return b.BytesOrPanic()
}
