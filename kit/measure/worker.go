// SPDX-License-Identifier: Apache-2.0 OR MIT

// Each timed sample keeps one round trip alive and returns only numbers.
// Memory samples use fresh processes so an earlier call cannot set the peak.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

type request struct {
	Mode, Suite, Purpose string
	Recipients           int
	Signed               bool
	Sizes                []int
}

type sample struct {
	Size int   `json:"size"`
	Wire int   `json:"wire"`
	Seal int64 `json:"seal_ns,omitempty"`
	Open int64 `json:"open_ns,omitempty"`
}

type result struct {
	Reader  int64    `json:"reader_ns,omitempty"`
	Signer  int64    `json:"signer_ns,omitempty"`
	Samples []sample `json:"samples"`
	RSS     int64    `json:"rss"`
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type options struct {
	seal hfc.SealOptions
	open hfc.OpenOptions
}

func setup(q request, count int, times *result) *options {
	if q.Suite == "aes" {
		return nil
	}
	p := must(hfc.NewPolicy(q.Purpose, q.Suite, q.Signed))
	keys := make([]*hfc.DecryptionKey, count)
	start := time.Now()
	for i := range keys {
		keys[i] = must(hfc.GenerateDecryptionKey(q.Suite))
	}
	times.Reader = time.Since(start).Nanoseconds()
	s := hfc.SealOptions{Policy: p, Purpose: q.Purpose}
	o := hfc.OpenOptions{Policy: p, Purpose: q.Purpose, Key: keys[0]}
	for _, key := range keys {
		s.To = append(s.To, key.Public())
	}
	if q.Signed {
		start = time.Now()
		s.Sign = must(hfc.GenerateSigningKey(q.Suite))
		times.Signer = time.Since(start).Nanoseconds()
		o.Trust = []*hfc.VerificationKey{s.Sign.Public()}
	}
	return &options{s, o}
}

func measure(n int, opts *options, sealOnly bool) sample {
	data := bytes.Repeat([]byte{'Z'}, n)
	var file, plain []byte
	var start, sealed, opened time.Time
	if opts == nil {
		key, nonce := make([]byte, 32), make([]byte, 12)
		must(rand.Read(key))
		must(rand.Read(nonce))
		gcm := must(cipher.NewGCM(must(aes.NewCipher(key))))
		start = time.Now()
		file = gcm.Seal(nil, nonce, data, nil)
		sealed = time.Now()
		plain = must(gcm.Open(nil, nonce, file, nil))
		opened = time.Now()
	} else {
		start = time.Now()
		file = must(hfc.Seal(data, opts.seal))
		sealed = time.Now()
		if sealOnly {
			return sample{Size: n, Wire: len(file)}
		}
		plain = must(hfc.Open(file, opts.open)).Plaintext
		opened = time.Now()
	}
	if !bytes.Equal(data, plain) {
		panic("wrong content")
	}
	return sample{n, len(file), sealed.Sub(start).Nanoseconds(), opened.Sub(sealed).Nanoseconds()}
}

func readFixture(q request) sample {
	n := q.Sizes[0]
	key := must(hfc.ParseDecryptionKey(string(must(os.ReadFile("reader")))))
	p := must(hfc.ParsePolicy(string(must(os.ReadFile("policy")))))
	file := must(os.ReadFile(fmt.Sprintf("%d.hfc", n)))
	plain := must(hfc.Open(file, hfc.OpenOptions{Policy: p, Purpose: q.Purpose, Key: key})).Plaintext
	if len(plain) != n || bytes.Count(plain, []byte{'Z'}) != n {
		panic("wrong content")
	}
	return sample{Size: n, Wire: len(file)}
}

func run(q request) result {
	if q.Mode == "open" {
		return result{Samples: []sample{readFixture(q)}}
	}
	if q.Mode == "time" {
		measure(1024, setup(q, 1, &result{}), false)
	}
	var out result
	opts := setup(q, q.Recipients, &out)
	for _, n := range q.Sizes {
		out.Samples = append(out.Samples, measure(n, opts, q.Mode == "seal"))
	}
	return out
}

func main() {
	var q request
	if err := json.NewDecoder(os.Stdin).Decode(&q); err != nil {
		panic(err)
	}
	out := run(q)
	out.RSS = must(peakRSS())
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		panic(err)
	}
}
