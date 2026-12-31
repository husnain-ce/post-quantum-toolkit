// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build darwin || linux

package service

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func ok[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// shortFolder is under /tmp, because the path of a socket may have only about
// 100 bytes and the usual test folder on macOS is longer.
func shortFolder(t testing.TB) string {
	t.Helper()
	dir := ok[string](t)(os.MkdirTemp("/tmp", "hfc-"))
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func fullConfig(t testing.TB) Config {
	t.Helper()
	p := ok[*hfc.Policy](t)(hfc.NewPolicy("archive", hfc.HybridX25519, true))
	p = ok[*hfc.Policy](t)(hfc.ParsePolicy(p.String() + "purpose plain write=hybrid-x25519 read=hybrid-x25519 signed=no min-version=1\n"))
	key := ok[*hfc.DecryptionKey](t)(hfc.GenerateDecryptionKey(hfc.HybridX25519))
	sign := ok[*hfc.SigningKey](t)(hfc.GenerateSigningKey(hfc.HybridX25519))
	return Config{
		Policy: p, Key: key, To: []*hfc.EncryptionKey{key.Public()},
		Sign: sign, Trust: []*hfc.VerificationKey{sign.Public()}, MaxPlaintext: 100_000,
	}
}

func post(h http.Handler, target string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("HFC-Signature", "verified request-value")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type deadlines struct {
	*httptest.ResponseRecorder
	reads []time.Time
	write time.Time
}

func (w *deadlines) SetReadDeadline(d time.Time) error {
	w.reads = append(w.reads, d)
	return nil
}

func (w *deadlines) SetWriteDeadline(d time.Time) error {
	w.write = d
	return nil
}

func TestServiceDeadlines(t *testing.T) {
	h := newHandler(fullConfig(t))
	r := httptest.NewRequest(http.MethodPost, "/v0/seal?purpose=plain", strings.NewReader("one"))
	r.Header.Set("Content-Type", contentType)
	w := &deadlines{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	h.ServeHTTP(w, r)
	after := time.Now()
	if w.Code != http.StatusOK || len(w.reads) != 2 {
		t.Fatalf("status %d, read deadlines %v", w.Code, w.reads)
	}
	for _, bound := range []struct {
		name string
		at   time.Time
		secs int
	}{
		{"wait and read", w.reads[0], 65},
		{"read after admission", w.reads[1], 60},
		{"wait, read, process and write", w.write, 125},
	} {
		start := bound.at.Add(-time.Duration(bound.secs) * time.Second)
		if start.Before(before) || start.After(after) {
			t.Errorf("%s deadline after %s, want %ds", bound.name, bound.at.Sub(before), bound.secs)
		}
	}
}

func TestSealAndOpen(t *testing.T) {
	config := fullConfig(t)
	other := ok[*hfc.SigningKey](t)(hfc.GenerateSigningKey(hfc.HybridX25519))
	config.Trust = append([]*hfc.VerificationKey{other.Public()}, config.Trust...)
	h := newHandler(config)
	for _, purpose := range []string{"plain", "archive"} {
		t.Run(purpose, func(t *testing.T) {
			t.Parallel()
			sealHeader, openHeader := "unsigned", "unsigned"
			if purpose == "archive" {
				id := config.Sign.Public().ID().String()
				sealHeader, openHeader = "signed "+id, "verified "+id
			}
			for _, size := range []int{0, 1, 100_000} {
				plaintext := bytes.Repeat([]byte("x"), size)
				file := post(h, "/v0/seal?purpose="+purpose, plaintext)
				if file.Code != http.StatusOK || file.Header().Get("HFC-Signature") != sealHeader || file.Header().Get("Content-Type") != contentType {
					t.Fatalf("seal %s: %d %v", purpose, file.Code, file.Header())
				}
				got := post(h, "/v0/open?purpose="+purpose, file.Body.Bytes())
				if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), plaintext) || got.Header().Get("HFC-Signature") != openHeader || got.Header().Get("Content-Type") != contentType {
					t.Fatalf("open %s: %d %v, %d bytes", purpose, got.Code, got.Header(), got.Body.Len())
				}
			}
		})
	}
	// The service can also open files made by a different trusted signer.
	file := ok[[]byte](t)(hfc.Seal(nil, hfc.SealOptions{Policy: config.Policy, Purpose: "archive", To: config.To, Sign: other}))
	got := post(h, "/v0/open?purpose=archive", file)
	if got.Code != 200 || got.Header().Get("HFC-Signature") != "verified "+other.Public().ID().String() {
		t.Errorf("other signer: %d %v", got.Code, got.Header())
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/health", nil))
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("HFC-Signature") != "none" || w.Body.String() != "{\"status\":\"ok\"}\n" {
		t.Errorf("health: %d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestRefusals(t *testing.T) {
	config := fullConfig(t)
	r := newHandler(config)
	file := ok[[]byte](t)(hfc.Seal([]byte("hello"), hfc.SealOptions{Policy: config.Policy, Purpose: "archive", To: config.To, Sign: config.Sign}))
	changed := bytes.Clone(file)
	changed[len(changed)-1] ^= 1

	stranger := config
	stranger.Key = ok[*hfc.DecryptionKey](t)(hfc.GenerateDecryptionKey(hfc.HybridX25519))
	other := newHandler(stranger)
	openOnly, sealOnly, unsigned, untrusting := config, config, config, config
	untrusting.Trust = nil
	openOnly.To, sealOnly.Key, unsigned.Sign = nil, nil, nil

	for _, c := range []struct {
		name   string
		at     *handler
		target string
		body   []byte
		status int
		kind   string
	}{
		{"changed file", r, "/v0/open?purpose=archive", changed, 422, "failed"},
		{"not a file", r, "/v0/open?purpose=archive", []byte("hello"), 422, "bad-file"},
		{"untrusted", newHandler(untrusting), "/v0/open?purpose=archive", file, 403, "not-allowed"},
		{"another purpose", r, "/v0/open?purpose=plain", file, 403, "not-allowed"},
		{"empty purpose", r, "/v0/seal?purpose=", nil, 400, "bad-argument"},
		{"signing override", r, "/v0/seal?purpose=plain&sign=yes", nil, 400, "bad-argument"},
		{"trust override", r, "/v0/open?purpose=archive&trust=other", file, 400, "bad-argument"},
		{"unknown purpose", r, "/v0/seal?purpose=nothing", nil, 403, "not-allowed"},
		{"another key", other, "/v0/open?purpose=archive", file, 422, "no-key"},
		{"no purpose", r, "/v0/seal", nil, 400, "bad-argument"},
		{"purpose twice", r, "/v0/seal?purpose=archive&purpose=plain", nil, 400, "bad-argument"},
		{"another parameter", r, "/v0/seal?purpose=archive&x=1", nil, 400, "bad-argument"},
		{"broken query", r, "/v0/seal?purpose=archive&%zz", nil, 400, "bad-argument"},
		{"one byte too many", r, "/v0/seal?purpose=archive", make([]byte, 100_001), 413, "too-large"},
		{"file too large", r, "/v0/open?purpose=archive", make([]byte, hfc.MaxFile(100_000)+1), 413, "too-large"},
		{"unknown path", r, "/v1/seal?purpose=archive", nil, 404, "not-found"},
		{"path with a tail", r, "/v0/seal/?purpose=archive", nil, 404, "not-found"},
		{"wrong method", r, "/v0/health", nil, 405, "wrong-method"},
		{"seal without recipients", newHandler(openOnly), "/v0/seal?purpose=archive", nil, 403, "not-allowed"},
		{"open without a key", newHandler(sealOnly), "/v0/open?purpose=archive", file, 403, "not-allowed"},
		{"signing key missing", newHandler(unsigned), "/v0/seal?purpose=archive", nil, 500, "bad-argument"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := post(c.at, c.target, c.body)
			status, body := w.Code, w.Body.Bytes()
			if got := w.Header().Get("HFC-Signature"); got != "none" {
				t.Errorf("error signature header %q", got)
			}
			var got struct{ Error, Message string }
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatalf("%d %q: %v", status, body, err)
			}
			if status != c.status || got.Error != c.kind || got.Message == "" {
				t.Errorf("got %d %+v, want %d %s", status, got, c.status, c.kind)
			}
		})
	}
}

// The answer does not depend on the body, so none of it may enter memory.
func TestUnofferedOperationReadsNothing(t *testing.T) {
	config := fullConfig(t)
	config.To, config.Key = nil, nil
	for _, target := range []string{"/v0/seal?purpose=archive", "/v0/open?purpose=archive"} {
		body := strings.NewReader("content")
		r := httptest.NewRequest(http.MethodPost, target, body)
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		newHandler(config).ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || body.Len() != len("content") {
			t.Errorf("%s: %d, %d bytes left", target, w.Code, body.Len())
		}
	}
}

func TestOtherContentTypeIsRefused(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/v0/seal?purpose=archive", strings.NewReader("a"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	newHandler(fullConfig(t)).ServeHTTP(w, r)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("got %d", w.Code)
	}
}
