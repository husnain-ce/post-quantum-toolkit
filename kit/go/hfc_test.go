// SPDX-License-Identifier: Apache-2.0 OR MIT

package hfc

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

var suiteNames = []string{HybridX25519, HybridP384, Pure1024}

// setup is a policy with one purpose and the keys for it.
type setup struct {
	seal SealOptions
	open OpenOptions
}

func check[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func newSetup(t testing.TB, suite string, signed bool, recipients int) setup {
	t.Helper()
	p := check[*Policy](t)(NewPolicy("archive", suite, signed))
	s := setup{seal: SealOptions{Policy: p, Purpose: "archive"}, open: OpenOptions{Policy: p, Purpose: "archive"}}
	for range recipients {
		s.open.Key = check[*DecryptionKey](t)(GenerateDecryptionKey(suite))
		s.seal.To = append(s.seal.To, s.open.Key.Public())
	}
	if signed {
		s.seal.Sign = check[*SigningKey](t)(GenerateSigningKey(suite))
		s.open.Trust = []*VerificationKey{s.seal.Sign.Public()}
	}
	return s
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// eachSuite runs the test in every suite, signed and unsigned.
func eachSuite(t *testing.T, run func(t *testing.T, suite string, signed bool)) {
	for _, suite := range suiteNames {
		for _, signed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/signed=%t", suite, signed), func(t *testing.T) {
				t.Parallel()
				run(t, suite, signed)
			})
		}
	}
}

func TestRoundTrip(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string, signed bool) {
		for _, recipients := range []int{1, 2, 64} {
			s := newSetup(t, suite, signed, recipients)
			for _, size := range []int{0, 1, 65535, 65536, 65537, 200000} {
				plaintext := random(size)
				file := check[[]byte](t)(Seal(plaintext, s.seal))
				got, err := Open(file, s.open)
				if err != nil {
					t.Fatalf("%d bytes, %d recipients: %v", size, recipients, err)
				}
				if !bytes.Equal(got.Plaintext, plaintext) {
					t.Fatalf("%d bytes, %d recipients: another plaintext came back", size, recipients)
				}
				if h := got.Header; h.Suite != suite || h.Signed != signed || len(h.Recipients) != recipients || h.PolicyID != s.seal.Policy.ID() {
					t.Fatalf("wrong header: %+v", h)
				}
			}
		}
	})
}

func TestEveryChangedByteIsRefused(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string, signed bool) {
		s := newSetup(t, suite, signed, 1)
		file := check[[]byte](t)(Seal([]byte("hello"), s.seal))
		parallelFor(len(file), func(i int) {
			changed := bytes.Clone(file)
			changed[i] ^= byte(1 + i%255)
			if got, err := Open(changed, s.open); err == nil || got != nil {
				t.Errorf("a change of byte %d was accepted", i)
			}
		})
	})
}

func TestEveryTruncationIsRefused(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string, signed bool) {
		s := newSetup(t, suite, signed, 1)
		file := check[[]byte](t)(Seal([]byte("hello"), s.seal))
		parallelFor(len(file), func(n int) {
			if got, err := Open(file[:n], s.open); err == nil || got != nil {
				t.Errorf("the first %d bytes were accepted", n)
			}
		})
	})
}

func parallelFor(n int, do func(i int)) {
	const workers = 8
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := w; i < n; i += workers {
				do(i)
			}
		})
	}
	wg.Wait()
}

func TestFilesShareNoRandomness(t *testing.T) {
	s := newSetup(t, HybridX25519, false, 1)
	const files, encapsulation = 200, 1120
	plaintext := make([]byte, 65536*3)
	var mu sync.Mutex
	seen := map[string]bool{}
	parallelFor(files, func(int) {
		file, err := Seal(plaintext, s.seal)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		header := len(file) - 32 - 3*(65536+28)
		wrapped := header - 48
		seen[string(file[wrapped-encapsulation:wrapped])] = true
		seen[string(file[wrapped:header])] = true
		for i := range 3 {
			at := header + 32 + i*(65536+28)
			seen[string(file[at:at+12])] = true
			// All pieces are zero, so equal ciphertext means an equal key stream.
			seen[string(file[at+12:at+44])] = true
		}
	})
	if want := files * 8; len(seen) != want {
		t.Fatalf("%d different values, want %d", len(seen), want)
	}
}

// TestLargeFile guards against a slip that made an old draft slow: joining the
// records piece by piece copies the file again and again. Reserved memory shows
// that, and unlike a clock it gives the same answer on a busy computer.
func TestLargeFile(t *testing.T) {
	const size = 64 << 20
	s := newSetup(t, HybridX25519, true, 1)
	plaintext := random(size)
	reserved := func(run func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		run()
		t.Logf("%v", time.Since(start))
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	var file []byte
	var got *Opened
	if n := reserved(func() { file = check[[]byte](t)(Seal(plaintext, s.seal)) }); n > size*5/4 {
		t.Errorf("sealing reserved %d bytes", n)
	}
	if n := reserved(func() { got = check[*Opened](t)(Open(file, s.open)) }); n > size*5/4 {
		t.Errorf("opening reserved %d bytes", n)
	}
	if !bytes.Equal(got.Plaintext, plaintext) {
		t.Error("another plaintext came back")
	}
}

func BenchmarkSeal64MiB(b *testing.B) {
	for _, suite := range suiteNames {
		b.Run(suite, func(b *testing.B) {
			s := newSetup(b, suite, true, 1)
			plaintext := random(64 << 20)
			b.SetBytes(int64(len(plaintext)))
			for b.Loop() {
				check[[]byte](b)(Seal(plaintext, s.seal))
			}
		})
	}
}

func BenchmarkOpen64MiB(b *testing.B) {
	for _, suite := range suiteNames {
		b.Run(suite, func(b *testing.B) {
			s := newSetup(b, suite, true, 1)
			file := check[[]byte](b)(Seal(random(64<<20), s.seal))
			b.SetBytes(64 << 20)
			for b.Loop() {
				check[*Opened](b)(Open(file, s.open))
			}
		})
	}
}
