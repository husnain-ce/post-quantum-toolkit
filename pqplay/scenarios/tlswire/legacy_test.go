// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire_test

import (
	"bytes"
	"crypto/tls"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

// The restricted offers in verify check signatures and points. Also
// check a normal TLS 1.2 connection and a refusal on the same listener.
func TestLegacyOffers(t *testing.T) {
	lab := newLab(t)
	for _, number := range []int{216, 217, 218, 219} {
		f := start(t, lab, number, nil)
		cfg := f.client(p)
		cfg.MaxVersion = tls.VersionTLS12
		f.connect(t, cfg).require(t, p, false)
		for _, tc := range []struct {
			group    tls.CurveID
			scheme   tls.SignatureScheme
			positive int
		}{{p, tls.PKCS1WithSHA1, 216}, {21, tls.PKCS1WithSHA256, 218}} {
			o := listed()
			o.groups = []tls.CurveID{tc.group}
			o.signature12 = tc.scheme
			c := f.dial(t)
			o.send(t, c, 0)
			kind, data := record(t, c)
			c.Close()
			if number == tc.positive {
				if kind != 22 || len(data) == 0 || data[0] != 2 {
					t.Errorf("%d: missing ServerHello", number)
				}
			} else if kind != 21 || !bytes.Equal(data, []byte{2, 40}) {
				t.Errorf("%d: expected handshake failure for %v, %v", number, tc.group, tc.scheme)
			}
		}
	}
}

func TestEMSOnlyWhenOffered(t *testing.T) {
	lab := newLab(t)
	for _, number := range []int{220, 221} {
		f := start(t, lab, number, nil)
		f.connect(t, f.ordinary()).require(t, p, true)
		for _, offerEMS := range []bool{false, true} {
			o := listed()
			o.groups = []tls.CurveID{p}
			o.signature12 = tls.PKCS1WithSHA256
			if offerEMS {
				o.extraExtension = 23
			}
			c := f.dial(t)
			o.send(t, c, 0)
			var messages flight
			hello := messages.next(t, c, 2)
			c.Close()
			var session, extensions cryptobyte.String
			if !hello.Skip(34) || !hello.ReadUint8LengthPrefixed(&session) || !hello.Skip(3) ||
				(!hello.Empty() && !hello.ReadUint16LengthPrefixed(&extensions)) || !hello.Empty() {
				t.Fatal("invalid ServerHello")
			}
			got := false
			for !extensions.Empty() {
				var id uint16
				var data cryptobyte.String
				if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&data) {
					t.Fatal("invalid extension")
				}
				if id == 23 {
					if got || !data.Empty() {
						t.Fatal("invalid EMS extension")
					}
					got = true
				}
			}
			if got != (number == 220 && offerEMS) {
				t.Errorf("%d: offered EMS %v, got %v", number, offerEMS, got)
			}
		}
	}
}
