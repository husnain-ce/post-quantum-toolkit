// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func dnsTarget() Target {
	return Target{Host: play.DNSName, Port: 20700, ID: "dns-example", Protocol: play.DNS}
}

func digParse(t *testing.T, out string) (result, error) {
	t.Helper()
	return tool(t, "dig").Parse(dnsTarget(), []byte(out), nil, 0)
}

// The recordings are what dig printed for the lab's scenarios.
func TestDigRecordings(t *testing.T) {
	const yes, no, unknown = play.Yes, play.No, play.Unknown
	// What a zone without any of these records shows.
	plain := result{play.QNullMX: no, play.QCAA: no, play.QCAAInherited: no, play.QDNSSECSigned: no, play.QDNSSECDS: no,
		play.QMTASTS: no, play.QTLSRPT: no, play.QDKIM: no}
	with := func(more result) result {
		r := maps.Clone(plain)
		maps.Copy(r, more)
		return r
	}
	for name, want := range map[string]result{
		"caa-parent":  with(result{play.QCAA: yes, play.QCAAInherited: yes}),
		"signed-sha1": with(result{play.QDNSSECSigned: yes, play.QDNSSECDS: yes, play.QDNSSECRSASHA1: yes}),
		// A certificate and a key length are not something dig shows.
		"tlsa-match": with(result{play.QTLSA: yes, play.QNullMX: no, play.QMXNoAddress: no}),
		"dkim-tcp":   with(result{play.QDKIM: yes}),
		"policy-sts": with(result{play.QMTASTS: yes}),
		"mx-null":    with(result{play.QNullMX: yes}),
		"mx-missing": with(result{play.QNullMX: no, play.QTLSA: no, play.QMXNoAddress: yes}),
		"failure-one": {play.QCAA: unknown, play.QCAAInherited: unknown, play.QDNSSECSigned: unknown, play.QDNSSECDS: unknown,
			play.QMTASTS: unknown, play.QTLSRPT: unknown, play.QDKIM: unknown},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := digParse(t, sample(t, "dig-"+name+".txt"))
			if err != nil || !maps.Equal(got, want) {
				t.Errorf("got %v, %v\nwant %v", got, err, want)
			}
		})
	}
}

func TestDigReadsOnlyWhatIsThere(t *testing.T) {
	signed := sample(t, "dig-signed-sha1.txt")
	missing := sample(t, "dig-mx-missing.txt")
	answerOf := func(out string, q play.Question) play.Answer {
		got, err := digParse(t, out)
		if err != nil {
			t.Fatal(err)
		}
		return got[q]
	}
	// Keys without signatures over them do not show a signed zone.
	if a := answerOf(strings.ReplaceAll(signed, "RRSIG\tDNSKEY", "RRSIG\tOTHER"), play.QDNSSECSigned); a != play.No {
		t.Error("signed", a)
	}
	if a := answerOf(strings.Replace(signed, "DNSKEY\t257 3 5 ", "DNSKEY\t257 3 13 ", 1), play.QDNSSECRSASHA1); a != play.No {
		t.Error("algorithm", a)
	}
	// Without an MX that names the mail host, its records say nothing.
	other := strings.Replace(missing, "MX\t10 ", "MX\t10 other.", 1)
	if other == missing {
		t.Fatal("no MX record in the sample")
	}
	for _, q := range []play.Question{play.QTLSA, play.QMXNoAddress} {
		if a := answerOf(other, q); a != "" {
			t.Error(q, a)
		}
	}
}

func TestDigTexts(t *testing.T) {
	r := digReply{records: [][]string{{"TXT", `"v=ST" "Sv1; id=1"`}, {"TXT", `"a \"quoted\" \\ word"`}, {"CNAME", "x."}}}
	if got := r.texts(); !slices.Equal(got, []string{"v=STSv1; id=1", `a "quoted" \ word`}) {
		t.Errorf("%q", got)
	}
}

func TestDigRefuses(t *testing.T) {
	good := sample(t, "dig-caa-parent.txt")
	last := strings.LastIndex(good, ";; ->>HEADER<<-")
	for name, out := range map[string]string{
		"nothing":   "",
		"timeout":   ";; connection timed out; no servers could be reached\n",
		"cut off":   good[:last],
		"twice":     good + good,
		"damaged":   strings.Replace(good, "\tIN\tCAA\t0 issue", "\tXX\tCAA\t0 issue", 1),
		"oversized": good + strings.Repeat(" ", MaxOutput),
	} {
		if got, err := digParse(t, out); err == nil || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	if got, err := tool(t, "dig").Parse(dnsTarget(), []byte(good), nil, 9); err == nil || got != nil {
		t.Error("a failed exit", got, err)
	}
}

func TestDNSCommands(t *testing.T) {
	a := tool(t, "dig")
	program, args, _ := a.Command(dnsTarget(), "")
	if program != "dig" || !slices.Equal(args[:3], []string{"@127.0.0.1", "-p", "20700"}) ||
		!slices.Equal(args[len(args)-2:], []string{"mx.shop.example.test", "AAAA"}) {
		t.Fatal(program, args)
	}
	// The literal timeout and the port can have identical spellings.
	same := dnsTarget()
	same.Port = 3
	_, args, template := a.Command(same, "")
	if args[2] != "3" || template[3] != "{port}" || !slices.Contains(template, "+time=3") {
		t.Fatal(args, template)
	}
	// A server name is not a name to look up, and the other way round.
	wrong := dnsTarget()
	wrong.Host = play.Host
	if program, _, _ := a.Command(wrong, ""); program != "" {
		t.Error("asked about localhost")
	}
	g, err := NewGeneric([]string{"tool", "{host}", "{port}", "{mailport}", "{protocol}"})
	if err != nil {
		t.Fatal(err)
	}
	target := dnsTarget()
	target.MailPort = 20999
	if _, args, _ := g.Command(target, ""); !slices.Equal(args, []string{"shop.example.test", "20700", "20999", "dns"}) {
		t.Error(args)
	}
}

// These variants change one DNS result in a recording. The other
// questions and the split strings in the public key stay intact.
func TestDigMailRecords(t *testing.T) {
	key := sample(t, "dig-dkim-tcp.txt")
	i := strings.Index(key, `"v=DKIM1;`)
	if i < 0 {
		t.Fatal("missing DKIM record")
	}
	txt, _, _ := strings.Cut(key[i:], "\n")
	sts := sample(t, "dig-policy-sts.txt")
	mx := sample(t, "dig-mx-null.txt")
	for _, tc := range []struct {
		name, input, old, replacement string
		q                             play.Question
		want                          play.Answer
	}{
		{"default version", key, "v=DKIM1; k=rsa;", "k=rsa;", play.QDKIM, play.Yes},
		{"default version and algorithm", key, "v=DKIM1; k=rsa; ", "", play.QDKIM, play.Yes},
		{"revoked key", key, txt, `"v=DKIM1; k=rsa; p="`, play.QDKIM, play.No},
		{"missing key", key, txt, `"v=DKIM1; k=rsa"`, play.QDKIM, ""},
		{"duplicate key", key, "k=rsa;", "k=rsa; p=;", play.QDKIM, ""},
		{"invalid key", key, txt, `"v=DKIM1; p=AA=="`, play.QDKIM, ""},
		{"different version", sts, "Sv1; id=", "Sv10; id=", play.QMTASTS, play.No},
		{"missing id", sts, "id=20261230", "id=", play.QMTASTS, ""},
		{"cut string", sts, `20261230"`, "20261230", play.QMTASTS, ""},
		{"two exchanges", strings.Replace(mx, "ANSWER: 1,", "ANSWER: 2,", 1), "MX\t0 .", "MX\t0 .\nshop.example.test. 300 IN MX 10 mx.shop.example.test.", play.QNullMX, play.No},
		{"contradictory status", mx, "NOERROR, id: 30465", "NXDOMAIN, id: 30465", play.QNullMX, ""},
		{"incomplete set", mx, "ANSWER: 1,", "ANSWER: 2,", play.QNullMX, ""},
		{"bad preference", mx, "MX\t0 .", "MX\t? .", play.QNullMX, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(tc.input, tc.old) != 1 {
				t.Fatal("recording changed")
			}
			got, err := digParse(t, strings.Replace(tc.input, tc.old, tc.replacement, 1))
			if err != nil || got[tc.q] != tc.want {
				t.Fatalf("%s = %q, want %q (%v)", tc.q, got[tc.q], tc.want, err)
			}
		})
	}
}

// Only a complete authoritative denial establishes the absence of an MX.
func TestDigNoMX(t *testing.T) {
	sts := sample(t, "dig-policy-sts.txt")
	for _, tc := range []struct {
		name, data string
		want       play.Answer
	}{
		{"authoritative", sts, play.No},
		{"referral", strings.ReplaceAll(sts, "IN\tSOA", "IN\tNS"), ""},
		{"not authoritative", strings.ReplaceAll(sts, "qr aa;", "qr;"), ""},
		{"truncated", strings.ReplaceAll(sts, "qr aa;", "qr aa tc;"), ""},
		{"failed", sample(t, "dig-failure-one.txt"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := digParse(t, tc.data)
			if err != nil || got[play.QNullMX] != tc.want {
				t.Errorf("dns.mx.null = %q, want %q (%v)", got[play.QNullMX], tc.want, err)
			}
		})
	}
}
