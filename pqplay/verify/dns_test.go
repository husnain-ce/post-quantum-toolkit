// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

func TestDNSCatalogue(t *testing.T) {
	lab := labFor(t)
	seen := map[string]Observations{}
	var list []play.Scenario
	for _, s := range scenarios.All() {
		if s.Protocol != play.DNS {
			continue
		}
		list = append(list, s)
		o, err := ObserveLocal(t.Context(), lab, s.Protocol, s.New)
		if err != nil {
			t.Fatalf("%s: %v", s.ID, err)
		}
		seen[s.ID] = o
		for _, f := range s.Facts {
			v := o[f.Question]
			if f.Answer == play.Unknown {
				if v.Answer != NoAnswer || !strings.Contains(strings.Join(v.Trace, " "), "SERVFAIL") {
					t.Errorf("%s: missing SERVFAIL evidence: %+v", s.ID, v)
				}
				continue
			}
			opposite := play.Yes
			if f.Answer == play.Yes {
				opposite = play.No
			}
			wrong := play.Scenario{Facts: []play.Fact{{Question: f.Question, Answer: opposite}}}
			if d := Compare(wrong, o); len(d) != 1 || d[0].Kind != Contradiction {
				t.Errorf("%s: opposite of %s did not contradict %+v", s.ID, f.Question, v)
			}
		}
	}
	if len(list) != 24 {
		t.Fatalf("got %d DNS scenarios", len(list))
	}
	for id, diff := range CompareAll(list, seen) {
		if len(diff) != 0 {
			t.Errorf("%s: %+v", id, diff)
		}
	}
}

func dnsFixture(t *testing.T, lab *play.Lab, id string) *play.DNSHandler {
	t.Helper()
	for _, s := range scenarios.All() {
		if s.ID == id {
			h, err := s.New(lab)
			if err != nil {
				t.Fatal(err)
			}
			return h.(*play.DNSHandler)
		}
	}
	t.Fatal("missing scenario", id)
	return nil
}

func observeZone(t *testing.T, lab *play.Lab, h *play.DNSHandler) Observations {
	t.Helper()
	o, err := ObserveLocal(t.Context(), lab, play.DNS, func(*play.Lab) (play.Handler, error) { return h, nil })
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestDNSTransports(t *testing.T) {
	lab := labFor(t)
	h := dnsFixture(t, lab, "dns-dkim-tcp")
	reply := h.Reply
	var truncated, followed atomic.Bool
	h.Reply = func(q []byte, tcp bool) []byte {
		b := reply(q, tcp)
		if bytes.Contains(q, []byte("_domainkey")) {
			if !tcp && len(b) > 2 && b[2]&2 != 0 {
				truncated.Store(true)
			}
			if tcp && truncated.Load() {
				followed.Store(true)
			}
		}
		return b
	}
	o := observeZone(t, lab, h)
	want(t, o, Yes, play.QDKIM)
	want(t, o, No, play.QDKIMShort)
	if !followed.Load() {
		t.Fatal("no TCP lookup after truncated UDP reply")
	}

	// Complete datagrams must agree with TCP. A missing or incomplete
	// TCP reply after truncation cannot prove a key is absent.
	absent := dnsFixture(t, lab, "dns-dkim-absent")
	for _, mode := range []string{"disagree", "short", "missing"} {
		t.Run(mode, func(t *testing.T) {
			h.Reply = func(q []byte, tcp bool) []byte {
				if bytes.Contains(q, []byte("_domainkey")) {
					if !tcp && mode == "disagree" {
						return absent.Reply(q, false)
					}
					if tcp && mode == "short" {
						return reply(q, true)[:12]
					}
					if tcp && mode == "missing" {
						return nil
					}
				}
				return reply(q, tcp)
			}
			want(t, observeZone(t, lab, h), NoAnswer, play.QDKIM, play.QDKIMShort)
		})
	}
}

func TestDNSSECEvidence(t *testing.T) {
	lab := labFor(t)
	for _, id := range []string{"dns-signed", "dns-signed-sha1"} {
		h := dnsFixture(t, lab, id)
		for _, tc := range []struct {
			kind     uint16
			question play.Question
		}{{48, play.QDNSSECSigned}, {6, play.QDNSSECSigned}, {43, play.QDNSSECDS}} {
			// In these replies the signature or DS digest ends just
			// before the 11-byte EDNS record. Leave the key intact.
			bad := &play.DNSHandler{Reply: func(q []byte, tcp bool) []byte {
				b := h.Reply(q, tcp)
				if binary.BigEndian.Uint16(q[len(q)-15:]) == tc.kind {
					b[len(b)-12] ^= 1
				}
				return b
			}}
			o := observeZone(t, lab, bad)
			want(t, o, NoAnswer, tc.question)
			if tc.kind == 43 {
				want(t, o, Yes, play.QDNSSECSigned)
			} else {
				want(t, o, NoAnswer, play.QDNSSECRSASHA1)
				want(t, o, Yes, play.QDNSSECDS)
			}
		}
	}
}

func TestDNSTLSANeedsMail(t *testing.T) {
	lab := labFor(t)
	h := dnsFixture(t, lab, "dns-tlsa-match")
	o := observe(t, lab, play.DNS, h.Serve)
	want(t, o, Yes, play.QTLSA)
	want(t, o, NoAnswer, play.QTLSAMatch)
	h.Mail = dnsFixture(t, lab, "dns-tlsa-match").Mail
	want(t, observeZone(t, lab, h), No, play.QTLSAMatch)
	h.Mail = play.HandlerFunc(func(net.Conn) {})
	want(t, observeZone(t, lab, h), NoAnswer, play.QTLSAMatch)
}

func TestDNSFailureTwinsNeedEvidence(t *testing.T) {
	lab := labFor(t)
	var twins []play.Scenario
	seen := map[string]Observations{}
	for _, s := range scenarios.All() {
		if s.ID == "dns-failure-one" || s.ID == "dns-failure-two" {
			twins = append(twins, s)
			seen[s.ID] = observeZone(t, lab, &play.DNSHandler{Reply: func([]byte, bool) []byte { return nil }})
		}
	}
	for id, diff := range CompareAll(twins, seen) {
		if len(diff) != 1 {
			t.Errorf("%s: silence cannot confirm SERVFAIL", id)
		}
	}
}

func TestDNSAliasOwner(t *testing.T) {
	lab := labFor(t)
	h := dnsFixture(t, lab, "dns-policy-sts")
	reply := h.Reply
	// The TXT data still looks like an MTA-STS policy. Change only the
	// target in the CNAME, leaving the TXT at its original owner.
	h.Reply = func(q []byte, tcp bool) []byte {
		return bytes.Replace(reply(q, tcp), []byte("\x06policy"), []byte("\x06unused"), 1)
	}
	want(t, observeZone(t, lab, h), NoAnswer, play.QMTASTS)
}

func TestDNSLocalErrors(t *testing.T) {
	lab := labFor(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ObserveLocal(ctx, lab, play.DNS, func(*play.Lab) (play.Handler, error) {
		t.Fatal("cancelled observer started a server")
		return nil, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled observer: %v", err)
	}
	for _, h := range []play.Handler{play.HandlerFunc(func(net.Conn) {}), &play.DNSHandler{}} {
		if _, err := ObserveLocal(t.Context(), lab, play.DNS, func(*play.Lab) (play.Handler, error) { return h, nil }); err == nil {
			t.Errorf("accepted invalid local DNS handler %T", h)
		}
	}
}
