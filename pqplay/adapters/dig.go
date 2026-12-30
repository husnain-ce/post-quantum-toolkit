// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const (
	digZone   = play.DNSName
	digParent = "example.test"
	digMail   = "mx." + digZone
)

// digQueries are asked in one invocation. dig repeats a truncated reply
// over TCP by itself. The mail host is the one the DNS scenarios use; an
// answer about it counts only when the MX record names it.
var digQueries = [][2]string{
	{digZone, "CAA"},
	{digParent, "CAA"},
	{digZone, "DNSKEY"},
	{digZone, "DS"},
	{digZone, "MX"},
	{"_mta-sts." + digZone, "TXT"},
	{"_smtp._tls." + digZone, "TXT"},
	{"mail._domainkey." + digZone, "TXT"},
	{"_25._tcp." + digMail, "TLSA"},
	{digMail, "A"},
	{digMail, "AAAA"},
}

func digCommand(_ play.Protocol, _ bool) []string {
	// The display options override a ~/.digrc that shortens the output.
	args := []string{"dig", "@" + loopback, "-p", "{port}", "+norecurse", "+dnssec", "+nocmd", "+nostats",
		"+comments", "+question", "+answer", "+time=3", "+tries=1"}
	for _, q := range digQueries {
		args = append(args, q[0], q[1])
	}
	return args
}

// digReply is one printed reply: its status and the records of its answer.
type digReply struct {
	status        string
	authoritative bool
	soa           bool
	count         int
	records       [][]string // type, then the record's data as printed
}

// answered reports whether the reply answered at all. A name that does not exist
// is an answer too.
func (r digReply) answered() bool { return r.status == "NOERROR" || r.status == "NXDOMAIN" }

func (r digReply) of(kind string) (data []string) {
	for _, record := range r.records {
		if record[0] == kind {
			data = append(data, record[1])
		}
	}
	return data
}

// texts joins the strings of each TXT record, as its readers must.
func (r digReply) texts() (joined []string) {
	for _, data := range r.of("TXT") {
		var b strings.Builder
		for data != "" {
			if data[0] != '"' {
				return nil
			}
			data = data[1:]
			for len(data) > 0 && data[0] != '"' {
				if data[0] == '\\' {
					data = data[1:]
					if len(data) == 0 || (data[0] != '"' && data[0] != '\\') {
						return nil
					}
				}
				b.WriteByte(data[0])
				data = data[1:]
			}
			if len(data) == 0 {
				return nil
			}
			data = strings.TrimLeft(data[1:], " \t")
		}
		joined = append(joined, b.String())
	}
	return joined
}

func readDig(stdout []byte) (map[[2]string]digReply, error) {
	replies := map[[2]string]digReply{}
	status, section := "", ""
	var key [2]string
	var reply digReply
	finish := func() error {
		if key == ([2]string{}) {
			return nil
		}
		if _, twice := replies[key]; twice {
			return errors.New("dig printed one reply twice")
		}
		replies[key] = reply
		key = [2]string{}
		return nil
	}
	for line := range strings.SplitSeq(string(stdout), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, ";; ->>HEADER<<-"):
			if err := finish(); err != nil {
				return nil, err
			}
			_, rest, _ := strings.Cut(line, "status: ")
			status, _, _ = strings.Cut(rest, ",")
			reply, section = digReply{status: status}, ""
		case strings.HasPrefix(line, ";; flags: "):
			flags, counts, _ := strings.Cut(strings.TrimPrefix(line, ";; flags: "), ";")
			words := strings.Fields(flags)
			_, n, _ := strings.Cut(counts, "ANSWER: ")
			n, _, _ = strings.Cut(n, ",")
			count, err := strconv.Atoi(n)
			reply.count = count
			reply.authoritative = err == nil && slices.Contains(words, "aa") && !slices.Contains(words, "tc")
		case line == ";; QUESTION SECTION:":
			section = "question"
		case line == ";; AUTHORITY SECTION:":
			section = "authority"
		case line == ";; ANSWER SECTION:":
			section = "answer"
		case line == "" || strings.HasPrefix(line, ";;"):
			section = ""
		case section == "question":
			// ";name.  IN  TYPE"
			if f := strings.Fields(strings.TrimPrefix(line, ";")); len(f) == 3 && f[1] == "IN" {
				key = [2]string{strings.ToLower(strings.TrimSuffix(f[0], ".")), f[2]}
			}
		case section == "authority":
			f := strings.Fields(line)
			if len(f) >= 5 && f[2] == "IN" && f[3] == "SOA" {
				reply.soa = true
			}
		case section == "answer":
			// "name.  ttl  IN  TYPE  data"
			f := strings.Fields(line)
			if len(f) < 5 || f[2] != "IN" {
				return nil, errors.New("unreadable record in dig output")
			}
			rest := line
			for _, field := range f[:4] {
				_, rest, _ = strings.Cut(rest, field)
			}
			reply.records = append(reply.records, []string{f[3], strings.TrimSpace(rest)})
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	for _, q := range digQueries {
		if _, ok := replies[q]; !ok {
			return nil, errors.New("dig output lacks a reply")
		}
	}
	return replies, nil
}

// parseDig answers what the printed records show. It does not check a
// signature, compare a certificate or measure a key: dig does none of those.
func parseDig(_ Target, stdout, _ []byte) (findings, error) {
	replies, err := readDig(stdout)
	if err != nil {
		return nil, err
	}
	ask := func(name, kind string) digReply { return replies[[2]string{name, kind}] }
	out := findings{}
	answer := func(q play.Question, yes bool) {
		out[q] = play.No
		if yes {
			out[q] = play.Yes
		}
	}
	// present answers a question about one record from one reply. A failed
	// lookup can hide a record, which is said openly.
	present := func(q play.Question, r digReply, found bool) {
		if !r.answered() {
			out[q] = play.Unknown
			return
		}
		answer(q, found)
	}

	caa, above := ask(digZone, "CAA"), ask(digParent, "CAA")
	switch {
	case len(caa.of("CAA")) != 0:
		answer(play.QCAA, true)
		answer(play.QCAAInherited, false)
	case caa.answered() && above.answered():
		answer(play.QCAA, len(above.of("CAA")) != 0)
		answer(play.QCAAInherited, len(above.of("CAA")) != 0)
	default:
		out[play.QCAA], out[play.QCAAInherited] = play.Unknown, play.Unknown
	}

	keys := ask(digZone, "DNSKEY")
	signed := len(keys.of("DNSKEY")) != 0 && slices.ContainsFunc(keys.of("RRSIG"), func(s string) bool {
		return strings.HasPrefix(s, "DNSKEY ")
	})
	present(play.QDNSSECSigned, keys, signed)
	if signed {
		// "flags protocol algorithm key". 5 and 7 are RSA with SHA-1.
		answer(play.QDNSSECRSASHA1, slices.ContainsFunc(keys.of("DNSKEY"), func(k string) bool {
			f := strings.Fields(k)
			return len(f) > 2 && (f[2] == "5" || f[2] == "7")
		}))
	}
	ds := ask(digZone, "DS")
	present(play.QDNSSECDS, ds, len(ds.of("DS")) != 0)

	mx := ask(digZone, "MX")
	if mx.mailExchange(out) {
		tlsa := ask("_25._tcp."+digMail, "TLSA")
		present(play.QTLSA, tlsa, len(tlsa.of("TLSA")) != 0)
		four, six := ask(digMail, "A"), ask(digMail, "AAAA")
		switch {
		case len(four.of("A")) != 0 || len(six.of("AAAA")) != 0:
			answer(play.QMXNoAddress, false)
		case four.answered() && six.answered():
			answer(play.QMXNoAddress, true)
		default:
			out[play.QMXNoAddress] = play.Unknown
		}
	}

	ask("_mta-sts."+digZone, "TXT").mailTXT(out, play.QMTASTS)
	ask("_smtp._tls."+digZone, "TXT").mailTXT(out, play.QTLSRPT)
	ask("mail._domainkey."+digZone, "TXT").mailTXT(out, play.QDKIM)
	return out, nil
}
