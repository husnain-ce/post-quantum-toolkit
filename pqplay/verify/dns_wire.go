// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// This is a reader for the playground's authoritative, uncompressed
// messages. It never uses a system resolver or dials a name from DNS.
const (
	shop       = "shop.example.test"
	parentZone = "example.test"
	typeA      = 1
	typeCNAME  = 5
	typeSOA    = 6
	typeMX     = 15
	typeTXT    = 16
	typeAAAA   = 28
	typeDS     = 43
	typeRRSIG  = 46
	typeDNSKEY = 48
	typeTLSA   = 52
	typeCAA    = 257
)

type dnsClient struct {
	tcp, mail dialFunc
	udp       func([]byte, bool) []byte
	pool      *x509.CertPool
	queries   int
}

func dnsName(name string) []byte {
	var out []byte
	for part := range strings.SplitSeq(name, ".") {
		out = append(out, byte(len(part)))
		out = append(out, part...)
	}
	return append(out, 0)
}

func readDNSName(b *cryptobyte.String) (string, bool) {
	var labels []string
	start := len(*b)
	for {
		var part cryptobyte.String
		if !b.ReadUint8LengthPrefixed(&part) || len(part) > 63 || start-len(*b) > 255 || bytes.ContainsAny(part, ".\x00") {
			return "", false
		}
		if len(part) == 0 {
			return strings.ToLower(strings.Join(labels, ".")), true
		}
		labels = append(labels, string(part))
	}
}

// Request signatures (EDNS DO) and allow 1232 bytes over UDP.
func dnsQuery(id uint16, name string, kind uint16) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1)
	q = append(q, dnsName(name)...)
	q = binary.BigEndian.AppendUint16(q, kind)
	return append(q, 0, 1, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
}

func dnsExchange(ctx context.Context, dial dialFunc, use func(net.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, maxExchange)
	defer cancel()
	conn, err := open(ctx, dial)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	return use(conn)
}

func (d *dnsClient) query(ctx context.Context, name string, kind uint16) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Reserve one connection for STARTTLS, counting datagrams as well.
	if d.queries >= (maxConnections-1)/2 {
		return nil, errors.New("DNS query limit reached")
	}
	d.queries++
	q := dnsQuery(uint16(d.queries), name, kind)
	var udp, tcp []byte
	if d.udp != nil {
		udp = d.udp(bytes.Clone(q), false)
		if len(udp) > 1232 || !dnsHeader(q, udp) {
			return nil, errors.New("invalid UDP reply")
		}
	}
	// Always check the framed transport. A truncated datagram gives no
	// answer of its own, so only the TCP reply can settle that lookup.
	err := dnsExchange(ctx, d.tcp, func(c net.Conn) error {
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		if _, err := c.Write(append(frame, q...)); err != nil {
			return err
		}
		var size uint16
		if err := binary.Read(c, binary.BigEndian, &size); err != nil {
			return err
		}
		tcp = make([]byte, size)
		_, err := io.ReadFull(c, tcp)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !dnsHeader(q, tcp) || tcp[2]&2 != 0 {
		return nil, errors.New("invalid or truncated TCP reply")
	}
	if udp != nil && udp[2]&2 == 0 && !bytes.Equal(udp, tcp) {
		return nil, errors.New("UDP and TCP replies differ")
	}
	return tcp, nil
}

func dnsHeader(q, msg []byte) bool {
	end := len(q) - 11 // omit the EDNS record
	return len(msg) >= end && bytes.Equal(msg[:2], q[:2]) && msg[2]&0xf8 == 0x80 &&
		binary.BigEndian.Uint16(msg[4:]) == 1 && bytes.Equal(msg[12:end], q[12:end])
}

type dnsRR struct {
	owner string
	kind  uint16
	ttl   uint32
	data  cryptobyte.String
}

func readRR(b *cryptobyte.String) (dnsRR, bool) {
	var r dnsRR
	var class uint16
	var ok bool
	r.owner, ok = readDNSName(b)
	ok = ok && b.ReadUint16(&r.kind) && b.ReadUint16(&class) && class == 1 &&
		b.ReadUint32(&r.ttl) && b.ReadUint16LengthPrefixed(&r.data)
	return r, ok
}

var errServfail = errors.New("DNS returned SERVFAIL")

// Only a matching answer or an authoritative denial counts. An error,
// especially SERVFAIL, says nothing about whether a record exists.
func parseDNS(msg []byte, name string, kind uint16) ([]dnsRR, error) {
	if len(msg) < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	code := msg[3] & 15
	if code != 2 && (msg[2]&4 == 0 || code != 0 && code != 3) {
		return nil, fmt.Errorf("no authoritative answer (DNS code %d)", code)
	}
	b := cryptobyte.String(msg[12:])
	if _, ok := readDNSName(&b); !ok || !b.Skip(4) {
		return nil, io.ErrUnexpectedEOF
	}
	zone := shop
	if kind == typeDS || name == parentZone {
		zone = parentZone
	}
	var answers []dnsRR
	denied := false
	for _, offset := range []int{6, 8} {
		for range binary.BigEndian.Uint16(msg[offset:]) {
			r, ok := readRR(&b)
			if !ok {
				return nil, errors.New("invalid DNS record")
			}
			if offset == 6 {
				answers = append(answers, r)
			} else if r.kind == typeSOA && r.owner == zone {
				denied = true
			}
		}
	}
	if binary.BigEndian.Uint16(msg[10:]) != 1 || !bytes.Equal(b, []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}) {
		return nil, errors.New("invalid DNS additional section")
	}
	if code == 2 && binary.BigEndian.Uint32(msg[6:]) == 0 {
		return nil, errServfail
	}
	if code == 2 || len(answers) == 0 && !denied || len(answers) > 0 && code != 0 {
		return nil, errors.New("inconsistent DNS answer or missing authority")
	}
	return answers, nil
}

// The lab has one record per set, optionally accompanied by a signature.
// Resolve aliases by owner, even if the target appears later in the reply.
type dnsSet struct {
	record, signature dnsRR
}

func (d *dnsClient) lookup(ctx context.Context, name string, kind uint16) (dnsSet, error) {
	var records []dnsRR
	for range 8 {
		if len(records) == 0 {
			msg, err := d.query(ctx, name, kind)
			if err != nil {
				return dnsSet{}, err
			}
			records, err = parseDNS(msg, name, kind)
			if err != nil || len(records) == 0 {
				return dnsSet{}, err
			}
		}
		var set dnsSet
		var alias string
		for _, r := range records {
			if r.owner != name {
				continue
			}
			switch r.kind {
			case kind:
				if set.record.kind != 0 {
					return dnsSet{}, errors.New("multiple records in DNS set")
				}
				set.record = r
			case typeRRSIG:
				if len(r.data) < 2 || binary.BigEndian.Uint16(r.data) != kind || set.signature.kind != 0 {
					return dnsSet{}, errors.New("unexpected RRSIG")
				}
				set.signature = r
			case typeCNAME:
				b := r.data
				target, ok := readDNSName(&b)
				if !ok || len(b) != 0 || target == "" || alias != "" {
					return dnsSet{}, errors.New("invalid CNAME")
				}
				alias = target
			}
		}
		if alias == "" && set.record.kind == kind {
			return set, nil
		}
		if alias == "" || set.record.kind != 0 || set.signature.kind != 0 {
			return dnsSet{}, errors.New("unexpected DNS answer")
		}
		name = alias
		if len(records) == 1 {
			records = nil
		}
	}
	return dnsSet{}, errors.New("too many DNS aliases")
}
