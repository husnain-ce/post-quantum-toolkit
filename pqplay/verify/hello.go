// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// These offers can establish a refusal or a request for a share. A
// ServerHello on its own does not prove completion of a key exchange.
func wireCheck(q play.Question, groups []tls.CurveID, share tls.CurveID) check {
	return check{q, func(c net.Conn, _ Observations) (Answer, string) {
		hello, err := clientHello(groups, share)
		if err != nil {
			return NoAnswer, err.Error()
		}
		if _, err := c.Write(hello); err != nil {
			return NoAnswer, err.Error()
		}
		reply, err := readReply(c)
		if err != nil {
			var alert tls.AlertError
			if errors.As(err, &alert) && refusal(alert) {
				return No, err.Error()
			}
			return NoAnswer, err.Error()
		}
		if reply.retry {
			if !slices.Contains(groups, reply.group) || reply.group == share {
				return NoAnswer, "invalid group in HelloRetryRequest"
			}
			return answer(isPQ(reply.group)), fmt.Sprintf("HelloRetryRequest for 0x%04x", uint16(reply.group))
		}
		if reply.group != share {
			return NoAnswer, "ServerHello chose a share that was not sent"
		}
		if q == play.QPQRetry {
			return No, "ServerHello accepted X25519 without retry"
		}
		return NoAnswer, fmt.Sprintf("ServerHello chose 0x%04x, handshake not completed", uint16(share))
	}}
}

func publicShare(id tls.CurveID) ([]byte, error) {
	var share []byte
	if id == tls.X25519 || id == kyberDraft {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		share = key.PublicKey().Bytes()
	}
	if id == mlkem768 || id == kyberDraft {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		// The withdrawn draft put the X25519 share before the encoded
		// encapsulation key. We only send this public offer.
		share = append(share, key.EncapsulationKey().Bytes()...)
	}
	if id == mlkem1024 {
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return key.EncapsulationKey().Bytes(), nil
	}
	return share, nil
}

// RFC 8446 sections 4.1.2 and 4.2.8. Send exactly one share, even when
// several other groups are listed ahead of it.
func clientHello(groups []tls.CurveID, share tls.CurveID) ([]byte, error) {
	key, err := publicShare(share)
	if err != nil {
		return nil, err
	}
	var random [32]byte
	rand.Read(random[:])
	var b cryptobyte.Builder
	b.AddUint8(22) // handshake record
	b.AddUint16(tls.VersionTLS10)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1) // ClientHello
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.VersionTLS12)
			b.AddBytes(random[:])
			b.AddUint8(0) // empty legacy session ID
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
				b.AddUint16(tls.TLS_AES_256_GCM_SHA384)
				b.AddUint16(tls.TLS_CHACHA20_POLY1305_SHA256)
			})
			b.AddBytes([]byte{1, 0}) // null compression
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				helloExtensions(b, groups, share, key)
			})
		})
	})
	return b.Bytes()
}

func serverName(b *cryptobyte.Builder) {
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)
		b.AddUint16(uint16(len(play.Host)))
		b.AddBytes([]byte(play.Host))
	})
}

func helloExtensions(b *cryptobyte.Builder, groups []tls.CurveID, share tls.CurveID, key []byte) {
	extension(b, 0, serverName)
	extension(b, 43, func(b *cryptobyte.Builder) {
		b.AddUint8(2)
		b.AddUint16(tls.VersionTLS13)
	})
	extension(b, 13, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, sig := range []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384,
				tls.ECDSAWithP521AndSHA512, tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512, tls.Ed25519} {
				b.AddUint16(uint16(sig))
			}
		})
	})
	extension(b, 10, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, id := range groups {
				b.AddUint16(uint16(id))
			}
		})
	})
	extension(b, 51, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(uint16(share))
			b.AddUint16(uint16(len(key)))
			b.AddBytes(key)
		})
	})
}

func extension(b *cryptobyte.Builder, id uint16, body cryptobyte.BuilderContinuation) {
	b.AddUint16(id)
	b.AddUint16LengthPrefixed(body)
}

type reply struct {
	group tls.CurveID
	retry bool
}

var badReply = errors.New("incomplete or invalid TLS reply")

// A handshake message can span records, or share one with its successor.
type flight struct {
	r       io.Reader
	pending cryptobyte.String
}

func (f *flight) next(kind uint8) (cryptobyte.String, error) {
	for {
		s := f.pending
		var body cryptobyte.String
		if len(s) > 0 && s[0] != kind || len(s) >= 4 && s[1] != 0 {
			return nil, badReply
		}
		if s.Skip(1) && s.ReadUint24LengthPrefixed(&body) {
			f.pending = s
			return body, nil
		}
		record, err := handshakeRecord(f.r)
		if err != nil {
			return nil, err
		}
		f.pending = append(f.pending, record...)
	}
}

func handshakeRecord(r io.Reader) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(h[3:]))
	if size == 0 || size > 1<<14 || h[1] != 3 || h[2] > 3 {
		return nil, badReply
	}
	record := make([]byte, size)
	if _, err := io.ReadFull(r, record); err != nil {
		return nil, err
	}
	if h[0] == 21 && size == 2 && record[0] == 2 {
		return nil, tls.AlertError(record[1])
	}
	if h[0] != 22 {
		return nil, badReply
	}
	return record, nil
}

func readReply(r io.Reader) (reply, error) {
	f := flight{r: r}
	hello, err := f.next(2)
	if err != nil {
		return reply{}, err
	}
	return parseHello(hello)
}

// RFC 8446 section 4.1.3 distinguishes a retry by this exact random value.
var retryRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

func parseHello(s cryptobyte.String) (reply, error) {
	var version, suite, group uint16
	var random []byte
	var session, exts cryptobyte.String
	var compression uint8
	if !s.ReadUint16(&version) || version != tls.VersionTLS12 || !s.ReadBytes(&random, 32) ||
		!s.ReadUint8LengthPrefixed(&session) || !session.Empty() || !s.ReadUint16(&suite) ||
		suite < tls.TLS_AES_128_GCM_SHA256 || suite > tls.TLS_CHACHA20_POLY1305_SHA256 ||
		!s.ReadUint8(&compression) || compression != 0 || !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return reply{}, badReply
	}
	retry := bytes.Equal(random, retryRandom)
	seen := make(map[uint16]bool)
	for !exts.Empty() {
		var id uint16
		var body cryptobyte.String
		if !exts.ReadUint16(&id) || seen[id] || !exts.ReadUint16LengthPrefixed(&body) {
			return reply{}, badReply
		}
		seen[id] = true
		switch id {
		case 43:
			if !body.ReadUint16(&version) || version != tls.VersionTLS13 || !body.Empty() {
				return reply{}, badReply
			}
		case 51:
			if !body.ReadUint16(&group) {
				return reply{}, badReply
			}
			if !retry {
				size := map[tls.CurveID]int{tls.X25519: 32, mlkem768: mlkem.CiphertextSize768, mlkem1024: mlkem.CiphertextSize1024, kyberDraft: 32 + mlkem.CiphertextSize768}
				var key cryptobyte.String
				if !body.ReadUint16LengthPrefixed(&key) || key.Empty() || len(key) != size[tls.CurveID(group)] {
					return reply{}, badReply
				}
			}
			if !body.Empty() {
				return reply{}, badReply
			}
		}
	}
	if !seen[43] || !seen[51] {
		return reply{}, badReply
	}
	return reply{tls.CurveID(group), retry}, nil
}
