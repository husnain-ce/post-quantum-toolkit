// SPDX-License-Identifier: Apache-2.0 OR MIT

package mail

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"

	"golang.org/x/crypto/cryptobyte"
)

// Go normally requests a missing hybrid share even when an X25519 share
// is present. For mail-no-retry enable the hybrid only when its share
// arrived. ClientHelloInfo exposes the groups but not the shares, so keep
// a bounded copy until crypto/tls has read and validated the ClientHello.
func serverWithOfferedShares(c net.Conn, config *tls.Config) *tls.Conn {
	var records bytes.Buffer
	conn := &helloConn{c, io.TeeReader(io.LimitReader(c, 128<<10), &records)}
	cfg := config.Clone()
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		conn.reader = c
		if hasHybridShare(records.Bytes()) {
			return config, nil
		}
		classic := config.Clone()
		classic.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		return classic, nil
	}
	return tls.Server(conn, cfg)
}

type helloConn struct {
	net.Conn
	reader io.Reader
}

func (c *helloConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// RFC 8446 sections 4.1.2 and 4.2.8. A ClientHello can span TLS records.
func hasHybridShare(records cryptobyte.String) bool {
	var hello cryptobyte.String
	for !records.Empty() {
		var fragment cryptobyte.String
		if records[0] != 22 || !records.Skip(3) || !records.ReadUint16LengthPrefixed(&fragment) {
			break
		}
		hello = append(hello, fragment...)
	}
	var ignored, extensions cryptobyte.String
	if !hello.Skip(4+2+32) || // handshake header, legacy version, random
		!hello.ReadUint8LengthPrefixed(&ignored) || // session ID
		!hello.ReadUint16LengthPrefixed(&ignored) || // cipher suites
		!hello.ReadUint8LengthPrefixed(&ignored) || // compression methods
		!hello.ReadUint16LengthPrefixed(&extensions) {
		return false
	}
	for !extensions.Empty() {
		var id uint16
		var data, shares cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&data) {
			return false
		}
		if id != 51 { // key_share
			continue
		}
		if !data.ReadUint16LengthPrefixed(&shares) {
			return false
		}
		for !shares.Empty() {
			var group uint16
			if !shares.ReadUint16(&group) || !shares.ReadUint16LengthPrefixed(&ignored) {
				return false
			}
			if tls.CurveID(group) == tls.X25519MLKEM768 {
				return true
			}
		}
	}
	return false
}
