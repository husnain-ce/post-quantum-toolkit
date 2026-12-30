// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns

import (
	"encoding/binary"
	"strings"
)

// All data is local. We serve the parent and the child on the same
// endpoint. A DS lookup at the delegation belongs to the parent.
const (
	parent = "example.test"
	domain = "shop." + parent
	ns     = "ns." + parent
	ttl    = 300

	a          = 1
	nameserver = 2
	cname      = 5
	soa        = 6
	opt        = 41
	ds         = 43
	rrsig      = 46
	caa        = 257
)

var be = binary.BigEndian

func name(s string) []byte {
	var b []byte
	for _, label := range strings.Split(s, ".") {
		if label != "" {
			b = append(append(b, byte(len(label))), label...)
		}
	}
	return append(b, 0)
}

type record struct {
	owner string
	kind  uint16
	data  []byte
}

func (r record) wire() []byte {
	b := be.AppendUint16(name(r.owner), r.kind)
	b = be.AppendUint16(b, 1)
	b = be.AppendUint32(b, ttl)
	b = be.AppendUint16(b, uint16(len(r.data)))
	return append(b, r.data...)
}

type zone struct {
	records     []record
	aliasTarget string
	failed      bool
	truncate    uint16
}

func basicZone() *zone {
	z := &zone{}
	for _, origin := range []string{parent, domain} {
		z.add(origin, nameserver, name(ns))
		data := append(name(ns), name("hostmaster."+parent)...)
		for _, n := range []uint32{1, 3600, 600, 86400, ttl} {
			data = be.AppendUint32(data, n)
		}
		z.add(origin, soa, data)
	}
	z.add(ns, a, []byte{127, 0, 0, 1})
	return z
}

func (z *zone) add(owner string, kind uint16, data []byte) {
	z.records = append(z.records, record{owner, kind, data})
}

func inside(s, origin string) bool { return s == origin || strings.HasSuffix(s, "."+origin) }

// Only single IN questions are needed. The question starts at offset 12
// so there is no previous domain name to point at. Preserve its spelling.
type query struct {
	owner    string
	kind     uint16
	end      int
	edns, do bool
	limit    int
}

func parse(b []byte) (query, bool) {
	q := query{limit: 512}
	if len(b) < 17 || b[2]&0xf8 != 0 || be.Uint16(b[4:]) != 1 || be.Uint32(b[6:]) != 0 {
		return q, false
	}
	i := 12
	var labels []string
	for {
		if i >= len(b) || i-12 >= 255 {
			return q, false
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(b) {
			return q, false
		}
		label := string(b[i : i+n])
		if strings.Contains(label, ".") {
			return q, false
		}
		labels = append(labels, label)
		i += n
	}
	if i+4 > len(b) || be.Uint16(b[i+2:]) != 1 {
		return q, false
	}
	q.owner = strings.ToLower(strings.Join(labels, "."))
	q.kind = be.Uint16(b[i:])
	q.end = i + 4
	extra := b[q.end:]
	switch be.Uint16(b[10:]) {
	case 0:
		return q, len(extra) == 0
	case 1:
		if len(extra) < 11 || extra[0] != 0 || be.Uint16(extra[1:]) != opt || extra[6] != 0 || int(be.Uint16(extra[9:])) != len(extra)-11 {
			return q, false
		}
		q.edns = true
		q.do = extra[7]&0x80 != 0
		q.limit = min(1232, max(512, int(be.Uint16(extra[3:]))))
		return q, true
	}
	return q, false
}

func (z *zone) lookup(owner string, kind uint16, do bool) (out []record) {
	for _, r := range z.records {
		if r.owner != owner {
			continue
		}
		if r.kind == kind || (do && r.kind == rrsig && be.Uint16(r.data) == kind) {
			out = append(out, r)
		}
	}
	return out
}

func (z *zone) answer(q query) (answers, authority []record, code byte) {
	if !inside(q.owner, parent) {
		return nil, nil, 5 // REFUSED
	}
	if z.failed {
		return nil, nil, 2 // SERVFAIL
	}
	answers = z.lookup(q.owner, q.kind, q.do)
	if len(answers) > 0 {
		return answers, nil, 0
	}
	// The only alias in these fixtures points directly at a local name.
	if alias := z.lookup(q.owner, cname, false); len(alias) > 0 {
		if target := z.lookup(z.aliasTarget, q.kind, q.do); len(target) > 0 {
			return append(alias, target...), nil, 0
		}
		answers = alias
	}
	exists := false
	for _, r := range z.records {
		if inside(r.owner, q.owner) {
			exists = true
			break
		}
	}
	if !exists {
		code = 3 // NXDOMAIN. An existing name without this type returns NOERROR.
	}
	origin := parent
	if inside(q.owner, domain) && !(q.owner == domain && q.kind == ds) {
		origin = domain
	}
	authority = z.lookup(origin, soa, q.do)
	if q.do {
		authority = append(authority, z.lookup(origin, nsec, true)...)
	}
	return answers, authority, code
}

func (z *zone) reply(b []byte, tcp bool) []byte {
	q, ok := parse(b)
	if !ok {
		return nil
	}
	ans, auth, code := z.answer(q)
	msg := append([]byte(nil), b[:q.end]...)
	msg[2] = 0x80 | b[2]&1 // QR, copy RD. Never claim recursion or validation.
	if code == 0 || code == 3 {
		msg[2] |= 4
	}
	msg[3] = code
	be.PutUint16(msg[6:], uint16(len(ans)))
	be.PutUint16(msg[8:], uint16(len(auth)))
	for _, section := range [][]record{ans, auth} {
		for _, r := range section {
			msg = append(msg, r.wire()...)
		}
	}
	var extra []byte
	if q.edns {
		extra = []byte{0, 0, opt, 4, 208, 0, 0, 0, 0, 0, 0}
		if q.do {
			extra[7] = 128
		}
	}
	forceTCP := z.truncate != 0 && q.kind == z.truncate && len(ans) > 0
	if !tcp && (forceTCP || len(msg)+len(extra) > q.limit) {
		msg = msg[:q.end]
		msg[2] |= 2
		clear(msg[6:10])
	}
	return append(msg, extra...)
}
