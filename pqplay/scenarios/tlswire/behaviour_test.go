// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire_test

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
)

// Observe the server's Write calls, since even the memory listener can
// coalesce them. Report only the prefix needed by this test.
type writeLengths struct {
	net.Conn
	sizes chan int
}

func (c *writeLengths) Write(b []byte) (int, error) {
	select {
	case c.sizes <- len(b):
	default:
	}
	return c.Conn.Write(b)
}

func TestServerHelloBoundaries(t *testing.T) {
	lab := newLab(t)
	for _, number := range []int{206, 207} {
		sizes := make(chan int, 3)
		f := start(t, lab, number, func(c net.Conn) net.Conn {
			return &writeLengths{c, sizes}
		})
		r := f.connect(t, f.ordinary())
		r.require(t, h, false)
		wire := bytes.NewReader(r.received)
		kind, body := record(t, wire)
		if kind != 22 || body[0] != 2 {
			t.Fatal("expected ServerHello")
		}
		if number == 206 {
			if len(body) != 2 {
				t.Fatal("expected a split handshake header")
			}
			for range 2 {
				kind, next := record(t, wire)
				if kind != 22 || len(next) == 0 {
					t.Fatal("expected three handshake records")
				}
				body = append(body, next...)
			}
		} else {
			if len(sizes) < 3 || <-sizes != 2 || <-sizes != 17 {
				t.Fatal("expected separate writes inside the record header and random")
			}
		}
		if len(body) != 4+int(binary.BigEndian.Uint32(body[:4])&0xffffff) {
			t.Fatal("record boundaries did not cover exactly one ServerHello")
		}
	}
}

func TestNameAndGREASE(t *testing.T) {
	lab := newLab(t)
	named := start(t, lab, 210, nil)
	for name, group := range map[string]tls.CurveID{"LOCALHOST": h, "127.0.0.1": x} {
		client := named.ordinary()
		client.ServerName = name // Go omits SNI for an IP address.
		named.connect(t, client).require(t, group, false)
	}
	other := listed()
	other.name = "other.invalid"
	checkRaw(t, named, other, reply{x, false})

	strict, ordinary := start(t, lab, 208, nil), start(t, lab, 201, nil)
	for _, value := range []uint16{0x0a0a, 0x5a5a, 0xfafa} {
		group, ext := listed(), listed()
		group.groups = append(group.groups, tls.CurveID(value))
		ext.extraExtension = value
		for _, o := range []offer{group, ext} {
			checkRaw(t, strict, o, reply{})
			checkRaw(t, ordinary, o, reply{h, true})
		}
	}
	// An unrecognised extension outside the reserved set still works.
	allowed := listed()
	allowed.extraExtension = 0xfa0a
	checkRaw(t, strict, allowed, reply{h, true})
}

func checkRaw(t *testing.T, f fixture, o offer, want reply) {
	t.Helper()
	c := f.dial(t)
	defer c.Close()
	o.send(t, c, x)
	if got := readReply(t, c); got != want {
		t.Fatalf("groups %v, name %q, extension %x: got %+v, want %+v", o.groups, o.name, o.extraExtension, got, want)
	}
}

func TestWithdrawnDraft(t *testing.T) {
	f := start(t, newLab(t), 205, nil)
	o := listed()
	o.groups = []tls.CurveID{oldDraft, x}
	checkRaw(t, f, o, reply{oldDraft, true})
	o.groups = []tls.CurveID{h, x}
	checkRaw(t, f, o, reply{x, false})
	o.groups = []tls.CurveID{oldDraft}
	c := f.dial(t)
	defer c.Close()
	o.send(t, c, 0) // empty key_share, no current groups
	if got := readReply(t, c); got != (reply{oldDraft, true}) {
		t.Fatalf("draft alone: got %+v", got)
	}
}

// Present a real TLS client through a fragmented ClientHello. The server
// must preserve the transcript, including bytes beyond the split header.
type fragmentClient struct {
	net.Conn
	done bool
}

func (c *fragmentClient) Write(b []byte) (int, error) {
	if c.done || len(b) < 8 || b[0] != 22 {
		return c.Conn.Write(b)
	}
	c.done = true
	end := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	for _, part := range [][]byte{b[5:6], b[6:8], b[8:end]} {
		buf := binary.BigEndian.AppendUint16(append([]byte(nil), b[:3]...), uint16(len(part)))
		if _, err := c.Conn.Write(append(buf, part...)); err != nil {
			return 0, err
		}
	}
	if end < len(b) {
		n, err := c.Conn.Write(b[end:])
		return end + n, err
	}
	return end, nil
}

func TestFragmentedClientHello(t *testing.T) {
	f := start(t, newLab(t), 200, nil)
	raw := f.dial(t)
	defer raw.Close()
	c := tls.Client(&fragmentClient{Conn: raw}, f.ordinary())
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if c.ConnectionState().CurveID != x {
		t.Fatal("the front did not select X25519")
	}
}
