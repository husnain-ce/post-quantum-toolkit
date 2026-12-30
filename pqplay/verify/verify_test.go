// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func labFor(t *testing.T) *play.Lab {
	t.Helper()
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	return lab
}

func serve(t *testing.T, h play.Handler) func() (net.Conn, error) {
	t.Helper()
	m := play.NewMemory()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		play.ServeListener(ctx, m, h)
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})
	return m.Dial
}

func observe(t *testing.T, lab *play.Lab, protocol play.Protocol, h play.HandlerFunc) Observations {
	t.Helper()
	o, err := (Options{}).Observe(t.Context(), serve(t, h), protocol, lab.Pool())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range play.Questions {
		v, ok := o[q.ID]
		if ok != slices.Contains(q.Protocols, protocol) || ok && v.Answer == "" {
			t.Fatalf("unexpected entry for %s on %s: %+v", q.ID, protocol, v)
		}
	}
	return o
}

func want(t *testing.T, o Observations, a Answer, questions ...play.Question) {
	t.Helper()
	for _, q := range questions {
		v := o[q]
		if v.Answer != a || (a != NoAnswer && len(v.Trace) == 0) {
			t.Errorf("%s want %s, got %+v", q, a, v)
		}
	}
}

func config(t *testing.T, lab *play.Lab, spec play.CertSpec, curves ...tls.CurveID) *tls.Config {
	t.Helper()
	cert, err := lab.Cert(spec)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: curves}
}

func server(cfg *tls.Config) play.HandlerFunc {
	return func(c net.Conn) { tls.Server(c, cfg).Handshake() }
}

func TestTLSAndWrongFacts(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{}, tls.X25519MLKEM768, tls.X25519)
	cfg.MinVersion = tls.VersionTLS13
	o := observe(t, lab, play.TLS, server(cfg))
	want(t, o, NoAnswer, play.QSHA1Signature, play.QSignedP224, play.QEMS, play.QPreferRSA)
	want(t, o, Yes, play.QTLS13, play.QPQ, play.QPQDefault, play.QX25519MLKEM, play.QX25519, play.QCertName)
	want(t, o, No, play.QTLS10, play.QTLS11, play.QTLS12, play.QPQOnly, play.QP256, play.QP256MLKEM, play.QP384MLKEM,
		play.QMLKEM768, play.QMLKEM1024, play.QKyberDraft, play.QStaticRSA, play.Q3DES, play.QCertPQ, play.QCertExpired, play.QCertWeakKey)
	if !strings.Contains(strings.Join(o[play.QCertName].Trace, " "), "chain verified") {
		t.Error(o[play.QCertName])
	}
	s := play.Scenario{Facts: []play.Fact{
		{Question: play.QTLS13, Answer: play.Yes, Why: "agrees"},
		{Question: play.QPQ, Answer: play.No, Why: "wrong refusal"},
		{Question: play.QP256, Answer: play.Yes, Why: "wrong acceptance"},
		{Question: play.QCertName, Answer: play.Unknown, Why: "name is observable"},
	}}
	d := Compare(s, o)
	if len(d) != 3 || d[0].Question != play.QPQ || d[0].Got != Yes || d[0].Want != play.No || d[0].Why != "wrong refusal" ||
		d[1].Got != No || d[2].Want != play.Unknown || len(d[1].Trace) == 0 {
		t.Fatal(d)
	}
	for _, diff := range d {
		if diff.Kind != Contradiction {
			t.Error(diff)
		}
	}
}

func TestMixedAndMissing(t *testing.T) {
	s := play.Scenario{Facts: []play.Fact{
		{Question: play.QPQ, Answer: play.Unknown},
		{Question: play.QTLS13, Answer: play.Unknown},
		{Question: play.QCertName, Answer: play.Yes},
		{Question: play.QTLS12, Answer: play.No},
	}}
	o := Observations{play.QPQ: {Answer: Mixed}, play.QTLS12: {Answer: Mixed}}
	d := Compare(s, o)
	if len(d) != 3 || d[0].Got != Mixed || d[0].Kind != Contradiction ||
		d[1].Got != NoAnswer || d[2].Got != Mixed || d[1].Kind != Inconclusive || d[2].Kind != Inconclusive {
		t.Fatal(d)
	}
}

func TestClassicalAndNoNameControl(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{}, tls.X25519, tls.CurveP256)
	other := config(t, lab, play.CertSpec{Names: []string{"elsewhere.invalid"}}, tls.X25519MLKEM768)
	var unnamed atomic.Int32
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName == "" {
			unnamed.Add(1)
			return other, nil
		}
		return nil, nil
	}
	o := observe(t, lab, play.TLS, server(cfg))
	want(t, o, Yes, play.QCertName, play.QTLS12, play.QTLS13, play.QX25519, play.QP256)
	want(t, o, No, play.QPQ, play.QPQDefault, play.QPQOnly, play.QPQRetry, play.QX25519MLKEM)
	if unnamed.Load() == 0 || !strings.Contains(strings.Join(o[play.QPQDefault].Trace, " "), "without server name") {
		t.Fatal(o[play.QPQDefault])
	}
}

func TestGroupOnlyAndRetry(t *testing.T) {
	lab := labFor(t)
	for _, g := range pqGroups {
		if g.id == kyberDraft || g.id == mlkem768 || (g.id == mlkem1024 && g.id.String() != "MLKEM1024") {
			continue
		}
		t.Run(string(g.q), func(t *testing.T) {
			cfg := config(t, lab, play.CertSpec{}, g.id)
			cfg.MinVersion = tls.VersionTLS13
			o := observe(t, lab, play.TLS, server(cfg))
			want(t, o, Yes, play.QPQOnly, play.QPQ, g.q, play.QPQRetry, play.QTLS13)
			want(t, o, No, play.QX25519, play.QP256)
			if !strings.Contains(strings.Join(o[play.QPQRetry].Trace, " "), "HelloRetryRequest") {
				t.Error(o[play.QPQRetry])
			}
		})
	}
}

func TestLegacyAndLeaf(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{
		Key: "rsa1024", Names: []string{"other.invalid"}, NotAfter: time.Now().Add(-time.Minute),
	})
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
	cfg.CipherSuites = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
	o := observe(t, lab, play.TLS, server(cfg))
	want(t, o, Yes, play.QTLS10, play.QTLS11, play.QTLS12, play.QStaticRSA, play.Q3DES, play.QCertWeakKey, play.QCertExpired)
	want(t, o, No, play.QCertExpiresSoon, play.QTLS13, play.QX25519, play.QP256, play.QCertPQ, play.QCertName, play.QPQ, play.QPQOnly)
}

func TestLossAndAlternation(t *testing.T) {
	lab := labFor(t)
	a := config(t, lab, play.CertSpec{}, tls.X25519MLKEM768, tls.X25519)
	b := config(t, lab, play.CertSpec{}, tls.X25519)
	var calls atomic.Int32
	o := observe(t, lab, play.TLS, func(c net.Conn) {
		n := calls.Add(1)
		if n%3 == 1 {
			return
		}
		if n%3 == 2 {
			server(a)(c)
		} else {
			server(b)(c)
		}
	})
	want(t, o, Mixed, play.QPQDefault)
	want(t, o, Yes, play.QTLS13, play.QX25519, play.QX25519MLKEM, play.QPQ)
	if v := o[play.QX25519MLKEM]; v.No == 0 || v.Yes == 0 {
		t.Errorf("lost the refusals alongside the successful exchanges: %+v", v)
	}
	v := o[play.QPQDefault]
	if v.Yes == 0 || v.No == 0 || v.Missing == 0 || calls.Load() > 200 {
		t.Fatalf("calls %d, evidence %+v", calls.Load(), v)
	}
}

func TestChangingService(t *testing.T) {
	lab := labFor(t)
	hybrid := server(config(t, lab, play.CertSpec{}, tls.X25519MLKEM768, tls.X25519))
	classic := server(config(t, lab, play.CertSpec{}, tls.X25519))
	for _, tc := range []struct {
		name      string
		useHybrid func(int32) bool
	}{
		{"short allowance", func(n int32) bool { return n <= 4 }},
		{"long turns", func(n int32) bool { return (n-1)/16%2 == 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			o := observe(t, lab, play.TLS, func(c net.Conn) {
				if tc.useHybrid(calls.Add(1)) {
					hybrid(c)
				} else {
					classic(c)
				}
			})
			want(t, o, Mixed, play.QPQDefault)
			want(t, o, Yes, play.QPQ, play.QX25519MLKEM)
		})
	}
}

func TestBrowserRefusal(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{}, tls.SecP256r1MLKEM768)
	cfg.MinVersion = tls.VersionTLS13
	o := observe(t, lab, play.TLS, server(cfg))
	want(t, o, Yes, play.QPQ, play.QP256MLKEM)
	want(t, o, No, play.QPQDefault)
	s := play.Scenario{Facts: []play.Fact{{Question: play.QPQDefault, Answer: play.Unknown}}}
	if d := Compare(s, o); len(d) != 1 || d[0].Kind != Contradiction || o[play.QPQDefault].Refused < 2 {
		t.Errorf("steady refusal: %+v, %v", o[play.QPQDefault], d)
	}
	classical := observe(t, lab, play.TLS, server(config(t, lab, play.CertSpec{}, tls.X25519)))
	if d := Compare(s, classical); len(d) != 1 || d[0].Kind != Contradiction {
		t.Errorf("a completed classical handshake settled the default: %v", d)
	}
	var calls atomic.Int32
	o = observe(t, lab, play.TLS, func(c net.Conn) {
		if calls.Add(1) == 1 {
			server(cfg)(c)
		}
	})
	want(t, o, NoAnswer, play.QPQDefault)
}

func TestTLS12WithoutTransportSuites(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{Key: "rsa2048"}, tls.X25519)
	cfg.MaxVersion = tls.VersionTLS12
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(h.CipherSuites, tls.TLS_RSA_WITH_AES_128_GCM_SHA256) {
			h.Conn.Close()
			return nil, net.ErrClosed
		}
		return nil, nil
	}
	o := observe(t, lab, play.TLS, server(cfg))
	want(t, o, Yes, play.QTLS12)
	want(t, o, NoAnswer, play.QStaticRSA)
	if o[play.QTLS12].Missing == 0 {
		t.Error("the broad offer was never tried")
	}
}

func TestSilenceAndLimit(t *testing.T) {
	lab := labFor(t)
	var calls atomic.Int32
	o := observe(t, lab, play.TLS, func(net.Conn) { calls.Add(1) })
	if calls.Load() != 200 {
		t.Fatalf("got %d calls", calls.Load())
	}
	for q, v := range o {
		if v.Answer != NoAnswer || v.No+v.Yes != 0 {
			t.Errorf("%s %+v", q, v)
		}
	}
}

func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	dial := serve(t, play.HandlerFunc(func(c net.Conn) {
		cancel()
		io.Copy(io.Discard, c)
		close(done)
	}))
	_, err := Observe(ctx, dial, play.TLS, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	<-done
}

func TestPauseAndTimeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		dial := func() (net.Conn, error) {
			calls.Add(1)
			return nil, io.EOF
		}
		start := time.Now()
		_, err := (Options{Pause: time.Minute}).Observe(t.Context(), dial, play.SSH, nil)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 5*time.Minute || calls.Load() != 5 {
			t.Fatalf("%v after %d calls in %v", err, calls.Load(), time.Since(start))
		}
		ctx, stop := context.WithCancel(t.Context())
		stop()
		_, err = Observe(ctx, dial, play.SSH, nil)
		if !errors.Is(err, context.Canceled) || calls.Load() != 5 {
			t.Fatal("dialled after cancellation")
		}
	})
}

func TestCancelledDialClosesLateResult(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	dial := serve(t, play.HandlerFunc(func(c net.Conn) {
		defer close(done)
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Error(err)
		}
	}))
	late, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	resume := make(chan struct{})
	_, err = Observe(ctx, func() (net.Conn, error) {
		cancel()
		<-resume
		return late, nil
	}, play.TLS, nil)
	close(resume)
	<-done
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func TestLargeOffersLost(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{})
	h := func(c net.Conn) {
		reader := bufio.NewReader(c)
		header, err := reader.Peek(5)
		if err != nil || binary.BigEndian.Uint16(header[3:]) > 900 {
			return
		}
		server(cfg)(bufferedConn{c, reader})
	}
	o := observe(t, lab, play.SMTP, mail("250-mail\r\n250 STARTTLS\r\n", "220 ready\r\n", h))
	want(t, o, Yes, play.QStartTLS, play.QTLS13, play.QCertName)
	want(t, o, No, play.QPQOnly)
	want(t, o, NoAnswer, play.QPQDefault, play.QPQ, play.QX25519MLKEM)
	if o[play.QTLS13].Missing == 0 || o[play.QStartTLS].Missing == 0 {
		t.Error("lost offers disappeared from the counts")
	}
}

func TestInvalidArgumentsDoNotDial(t *testing.T) {
	dial := func() (net.Conn, error) { t.Fatal("unexpected dial"); return nil, nil }
	if _, err := Observe(t.Context(), dial, "unknown", nil); err == nil {
		t.Error("unknown protocol accepted")
	}
	if _, err := Observe(t.Context(), nil, play.SSH, nil); err == nil {
		t.Error("nil dial accepted")
	}
	if _, err := (Options{Pause: -1}).Observe(t.Context(), dial, play.TLS, nil); err == nil {
		t.Error("negative pause accepted")
	}
}

func TestCipherAndTransportAreSeparate(t *testing.T) {
	lab := labFor(t)
	for _, tc := range []struct {
		suite          uint16
		rsa, tripleDES Answer
	}{
		{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, Yes, No},
		{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, No, Yes},
	} {
		cfg := config(t, lab, play.CertSpec{Key: "rsa2048"})
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		cfg.CipherSuites = []uint16{tc.suite}
		o := observe(t, lab, play.TLS, server(cfg))
		want(t, o, tc.rsa, play.QStaticRSA)
		want(t, o, NoAnswer, play.QPreferRSA)
		want(t, o, tc.tripleDES, play.Q3DES)
		want(t, o, No, play.QCertWeakKey)
	}
}

func TestAlternatingCertificates(t *testing.T) {
	lab := labFor(t)
	good := server(config(t, lab, play.CertSpec{}))
	bad := server(config(t, lab, play.CertSpec{Names: []string{"other.invalid"}}))
	var calls atomic.Int32
	o := observe(t, lab, play.TLS, func(c net.Conn) {
		if calls.Add(1)%2 == 0 {
			good(c)
		} else {
			bad(c)
		}
	})
	want(t, o, Mixed, play.QCertName)
	want(t, o, Yes, play.QTLS13, play.QPQDefault)
}
