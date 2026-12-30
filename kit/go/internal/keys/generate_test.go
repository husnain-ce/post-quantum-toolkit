// SPDX-License-Identifier: Apache-2.0 OR MIT

package keys

import (
	"bytes"
	"errors"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// An invalid P-384 draw is too rare to wait for. Refuse the first seed
// and count derivations to check that the successful result is reused.
type retrySuite struct {
	suites.Suite
	seeds [][]byte
}

func (s *retrySuite) PublicKey(use suites.Use, seed []byte) ([]byte, error) {
	s.seeds = append(s.seeds, bytes.Clone(seed))
	if len(s.seeds) == 1 {
		return nil, errors.New("retry")
	}
	return s.Suite.PublicKey(use, seed)
}

func TestSeedRetry(t *testing.T) {
	for _, use := range []suites.Use{suites.Encryption, suites.Signing} {
		s := &retrySuite{Suite: suites.All()[1]}
		k, err := Generate(s, use)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.seeds) != 2 || bytes.Equal(s.seeds[0], s.seeds[1]) || !bytes.Equal(k.Seed(), s.seeds[1]) {
			t.Errorf("expected one retry, got %d derivations", len(s.seeds))
		}
	}
}
