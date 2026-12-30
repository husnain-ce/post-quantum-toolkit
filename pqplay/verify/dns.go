// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func (d *dnsClient) observe(ctx context.Context) (Observations, error) {
	o := Observations{}
	d.caa(ctx, o)
	d.dnssec(ctx, o)
	d.policy(ctx, o, play.QMTASTS, "_mta-sts.", "v=STSv1", "id")
	d.policy(ctx, o, play.QTLSRPT, "_smtp._tls.", "v=TLSRPTv1", "rua")
	d.dkim(ctx, o)
	d.mx(ctx, o)
	for _, q := range play.Questions {
		if slices.Contains(q.Protocols, play.DNS) && o[q.ID].Answer == "" {
			o.add(q.ID, NoAnswer, "no applicable record was available to check")
		}
	}
	return o, ctx.Err()
}

func (d *dnsClient) caa(ctx context.Context, o Observations) {
	for _, name := range []string{shop, parentZone} {
		set, err := d.lookup(ctx, name, typeCAA)
		if err != nil {
			o.add(play.QCAA, NoAnswer, err.Error())
			o.add(play.QCAAInherited, NoAnswer, err.Error())
			return
		}
		if set.record.kind != 0 {
			data := set.record.data
			var tag cryptobyte.String
			if !data.Skip(1) || !data.ReadUint8LengthPrefixed(&tag) || len(tag) == 0 {
				o.add(play.QCAA, NoAnswer, "invalid CAA tag")
				return
			}
			detail := name + " publishes CAA with tag " + string(tag)
			o.add(play.QCAA, Yes, detail)
			o.add(play.QCAAInherited, answer(name == parentZone), detail)
			return
		}
	}
	for _, q := range []play.Question{play.QCAA, play.QCAAInherited} {
		o.add(q, No, "neither the child nor the parent publishes CAA")
	}
}

// Join strings within a single TXT record before interpreting its tags.
func (d *dnsClient) txt(ctx context.Context, prefix string) (string, error) {
	set, err := d.lookup(ctx, prefix+shop, typeTXT)
	if err != nil || set.record.kind == 0 {
		return "", err
	}
	data := set.record.data
	var text strings.Builder
	for len(data) > 0 {
		var part cryptobyte.String
		if !data.ReadUint8LengthPrefixed(&part) {
			return "", errors.New("incomplete TXT string")
		}
		text.Write(part)
	}
	return text.String(), nil
}

func dnsTag(text, key string) string {
	for field := range strings.SplitSeq(text, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
		if ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (d *dnsClient) policy(ctx context.Context, o Observations, q play.Question, prefix, version, tag string) {
	text, err := d.txt(ctx, prefix)
	if err != nil {
		o.add(q, NoAnswer, err.Error())
		return
	}
	v, _, _ := strings.Cut(text, ";")
	if strings.TrimSpace(v) != version {
		o.add(q, No, prefix+shop+" has no "+version+" record")
		return
	}
	if dnsTag(text, tag) == "" {
		o.add(q, NoAnswer, version+" record lacks "+tag)
		return
	}
	o.add(q, Yes, prefix+shop+" has a "+version+" record with "+tag)
}

func (d *dnsClient) dkim(ctx context.Context, o Observations) {
	text, err := d.txt(ctx, "mail._domainkey.")
	if err != nil {
		o.add(play.QDKIM, NoAnswer, err.Error())
		return
	}
	if text == "" {
		o.add(play.QDKIM, No, "no TXT record at selector mail")
		return
	}
	der, err := base64.StdEncoding.DecodeString(dnsTag(text, "p"))
	if err != nil || dnsTag(text, "k") != "rsa" || dnsTag(text, "v") != "DKIM1" {
		o.add(play.QDKIM, NoAnswer, "could not decode the DKIM key")
		return
	}
	key, err := x509.ParsePKIXPublicKey(der)
	pub, ok := key.(*rsa.PublicKey)
	if err != nil || !ok {
		o.add(play.QDKIM, NoAnswer, "invalid RSA public key")
		return
	}
	bits := pub.N.BitLen()
	detail := fmt.Sprintf("selector mail publishes a %d-bit RSA key", bits)
	o.add(play.QDKIM, Yes, detail)
	o.add(play.QDKIMShort, answer(bits < 2048), detail)
}

func (d *dnsClient) mx(ctx context.Context, o Observations) {
	set, err := d.lookup(ctx, shop, typeMX)
	if err != nil {
		o.add(play.QNullMX, NoAnswer, err.Error())
		return
	}
	if set.record.kind == 0 {
		o.add(play.QNullMX, No, "no MX record")
		return
	}
	b := set.record.data
	var pref uint16
	if !b.ReadUint16(&pref) {
		o.add(play.QNullMX, NoAnswer, "missing MX preference")
		return
	}
	host, ok := readDNSName(&b)
	if !ok || len(b) != 0 {
		o.add(play.QNullMX, NoAnswer, "invalid MX name")
		return
	}
	if host == "" {
		o.add(play.QNullMX, answer(pref == 0), fmt.Sprintf("MX points to the root with preference %d", pref))
		return
	}
	o.add(play.QNullMX, No, "MX names "+host)
	a, e4 := d.lookup(ctx, host, typeA)
	aaaa, e6 := d.lookup(ctx, host, typeAAAA)
	switch {
	case len(a.record.data) == 4 || len(aaaa.record.data) == 16:
		o.add(play.QMXNoAddress, No, host+" has a delivery address")
	case e4 == nil && e6 == nil && a.record.kind == 0 && aaaa.record.kind == 0:
		o.add(play.QMXNoAddress, Yes, host+" has neither A nor AAAA records")
	default:
		o.add(play.QMXNoAddress, NoAnswer, "could not check both address families")
	}
	d.tlsa(ctx, o, host)
}

func (d *dnsClient) tlsa(ctx context.Context, o Observations, host string) {
	name := "_25._tcp." + host
	set, err := d.lookup(ctx, name, typeTLSA)
	if err != nil {
		o.add(play.QTLSA, NoAnswer, err.Error())
		return
	}
	if set.record.kind == 0 {
		o.add(play.QTLSA, No, "no TLSA record at "+name)
		return
	}
	data := set.record.data
	if len(data) != 3+sha256.Size || !bytes.Equal(data[:3], []byte{3, 0, 1}) {
		o.add(play.QTLSA, NoAnswer, "expected a full certificate SHA-256 association")
		return
	}
	o.add(play.QTLSA, Yes, "TLSA 3 0 1 at "+name)
	if d.mail == nil {
		o.add(play.QTLSAMatch, NoAnswer, "no companion mail connection")
		return
	}
	var sum [sha256.Size]byte
	err = dnsExchange(ctx, d.mail, func(c net.Conn) error {
		if ready, detail := startTLS(c, play.Host); ready != Yes {
			return errors.New(detail)
		}
		conn := tls.Client(c, &tls.Config{RootCAs: d.pool, ServerName: host})
		if err := conn.HandshakeContext(ctx); err != nil {
			return err
		}
		sum = sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
		return nil
	})
	if err != nil {
		o.add(play.QTLSAMatch, NoAnswer, err.Error())
		return
	}
	o.add(play.QTLSAMatch, answer(bytes.Equal(sum[:], data[3:])), "compared the TLSA digest with the full STARTTLS leaf certificate")
}
