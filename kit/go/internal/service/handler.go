// SPDX-License-Identifier: Apache-2.0 OR MIT

package service

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

const contentType = "application/octet-stream"

type problem struct {
	status  int
	Kind    string `json:"error"`
	Message string `json:"message"`
}

type handler struct {
	config Config
	turns  chan struct{}
}

func newHandler(config Config) *handler {
	return &handler{config: config.withDefaults(), turns: make(chan struct{}, atOnce)}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Start the response deadline here so it includes waiting and processing.
	c, now := http.NewResponseController(w), time.Now()
	_ = c.SetReadDeadline(now.Add(h.config.WaitTime + h.config.BodyTime))
	_ = c.SetWriteDeadline(now.Add(h.config.WaitTime + 2*h.config.BodyTime))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("HFC-Signature", "none")

	switch r.URL.Path {
	case "/v0/health":
		if allowMethod(w, r, http.MethodGet) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		}
	case "/v0/seal":
		if allowMethod(w, r, http.MethodPost) && offered(w, len(h.config.To) != 0, "This service does not seal. It was started without --to.") {
			h.answer(w, r, h.config.MaxPlaintext, Config.seal)
		}
	case "/v0/open":
		if allowMethod(w, r, http.MethodPost) && offered(w, h.config.Key != nil, "This service does not open. It was started without --key.") {
			h.answer(w, r, hfc.MaxFile(h.config.MaxPlaintext), Config.open)
		}
	default:
		refuse(w, &problem{http.StatusNotFound, "not-found", "There is nothing at this path."})
	}
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	refuse(w, &problem{http.StatusMethodNotAllowed, "wrong-method", "This path takes " + method + " only."})
	return false
}

// offered refuses an operation that this service has no key for, before the
// body of the request enters memory.
func offered(w http.ResponseWriter, yes bool, message string) bool {
	if !yes {
		refuse(w, libraryProblem(&hfc.Error{Kind: hfc.NotAllowed, Message: message}))
	}
	return yes
}

type operation func(Config, string, []byte) ([]byte, string, error)

// answer runs one operation. The cheap checks come first, then the wait for a
// turn, and only then does the body enter memory.
func (h *handler) answer(w http.ResponseWriter, r *http.Request, limit int64, do operation) {
	purpose, p := readPurpose(r)
	if p == nil {
		p = checkBody(r, limit)
	}
	if p != nil {
		refuse(w, p)
		return
	}
	// Choose keys on a copy so concurrent requests for other purposes keep
	// their own signing rules. The file and request headers have no say.
	config := h.config
	signed, err := config.Policy.RequiresSignature(purpose)
	if err != nil {
		refuse(w, libraryProblem(err))
		return
	}
	if !signed {
		config.Sign, config.Trust = nil, nil
	}
	select {
	case h.turns <- struct{}{}:
		defer func() { <-h.turns }()
	case <-time.After(h.config.WaitTime):
		w.Header().Set("Retry-After", "1")
		refuse(w, &problem{http.StatusServiceUnavailable, "busy", "The service is busy. Try again in a moment."})
		return
	case <-r.Context().Done():
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(h.config.BodyTime))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		refuse(w, bodyProblem(err))
		return
	}
	out, signature, err := do(config, purpose, body)
	if err != nil {
		refuse(w, libraryProblem(err))
		return
	}
	w.Header().Set("HFC-Signature", signature)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	_, _ = w.Write(out) // the client is gone if this fails
}

func (c Config) seal(purpose string, body []byte) ([]byte, string, error) {
	file, err := hfc.Seal(body, hfc.SealOptions{
		Policy: c.Policy, Purpose: purpose, To: c.To, Sign: c.Sign, MaxPlaintext: c.MaxPlaintext,
	})
	if err != nil {
		return nil, "", err
	}
	if c.Sign != nil {
		return file, "signed " + c.Sign.Public().ID().String(), nil
	}
	return file, "unsigned", nil
}

func (c Config) open(purpose string, body []byte) ([]byte, string, error) {
	opened, err := hfc.Open(body, hfc.OpenOptions{
		Policy: c.Policy, Purpose: purpose, Key: c.Key, Trust: c.Trust, MaxPlaintext: c.MaxPlaintext,
	})
	if err != nil {
		return nil, "", err
	}
	if opened.Header.Signed {
		return opened.Plaintext, "verified " + opened.Header.Signer.String(), nil
	}
	return opened.Plaintext, "unsigned", nil
}

func readPurpose(r *http.Request) (string, *problem) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["purpose"]) != 1 || values.Get("purpose") == "" {
		return "", &problem{http.StatusBadRequest, string(hfc.BadArgument), "Give the purpose once, as ?purpose=NAME, and nothing else."}
	}
	return values["purpose"][0], nil
}

func checkBody(r *http.Request, limit int64) *problem {
	if r.Header.Get("Content-Type") != contentType {
		return &problem{http.StatusUnsupportedMediaType, string(hfc.BadArgument), "Send the bytes as " + contentType + "."}
	}
	if r.ContentLength > limit {
		return tooLarge()
	}
	return nil
}

func tooLarge() *problem {
	return &problem{http.StatusRequestEntityTooLarge, string(hfc.TooLarge), "The body is larger than this service accepts."}
}

func bodyProblem(err error) *problem {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return tooLarge()
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &problem{http.StatusRequestTimeout, "timeout", "The body did not arrive in time."}
	}
	return &problem{http.StatusBadRequest, string(hfc.BadArgument), "The body ended too early."}
}

var statuses = map[hfc.Kind]int{
	hfc.TooLarge:    http.StatusRequestEntityTooLarge,
	hfc.BadFile:     http.StatusUnprocessableEntity,
	hfc.NoKey:       http.StatusUnprocessableEntity,
	hfc.Failed:      http.StatusUnprocessableEntity,
	hfc.NotAllowed:  http.StatusForbidden,
	hfc.BadArgument: http.StatusInternalServerError,
}

// libraryProblem passes the kind and the message on. The caller chooses only
// the purpose and the bytes, so a wrong argument here means that the service
// was started with keys that do not fit the policy.
func libraryProblem(err error) *problem {
	e, ok := errors.AsType[*hfc.Error](err)
	if !ok {
		return &problem{http.StatusInternalServerError, string(hfc.Failed), "The service could not do this."}
	}
	return &problem{statuses[e.Kind], string(e.Kind), e.Message}
}

// refuse also ends the connection. Otherwise the server would first wait for the
// rest of a body that nobody wants. A client that is still sending gets a moment
// to notice.
func refuse(w http.ResponseWriter, p *problem) {
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(drainTime))
	writeJSON(w, p.status, p)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value) // the client is gone if this fails
}
