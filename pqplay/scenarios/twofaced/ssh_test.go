// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestAlternatingSSH(t *testing.T) {
	const hybrid, classical = ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519
	s := openSite(t, "two-alternating-ssh", answers{play.QSSHPQ: play.Yes, play.QSSHMLKEM: play.Yes})
	var hostKey []byte
	exchange := func(offer []string, want string) {
		t.Helper()
		var got string
		cfg := &ssh.ClientConfig{
			Config: ssh.Config{KeyExchanges: offer},
			User:   "test",
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				if hostKey == nil {
					hostKey = key.Marshal()
				}
				if !bytes.Equal(hostKey, key.Marshal()) {
					return errors.New("SSH host key changed")
				}
				return nil
			},
			// Called only after key exchange and the refusal of anonymous login.
			AuthCallback: func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
				got = ctx.Algorithms.KeyExchange
				return nil, nil
			},
		}
		conn, _, _, err := ssh.NewClientConn(s.dial(t), play.Host, cfg)
		if err == nil {
			conn.Close()
			t.Fatal("unexpected SSH login")
		}
		if want == "" {
			var mismatch *ssh.AlgorithmNegotiationError
			if !errors.As(err, &mismatch) || !slices.Contains(mismatch.RequestedAlgorithms, classical) ||
				slices.Contains(mismatch.RequestedAlgorithms, hybrid) {
				t.Fatalf("expected classical list without hybrid: %v", err)
			}
		}
		if got != want {
			t.Fatalf("SSH exchange = %q, want %q, error %v", got, want, err)
		}
	}
	for _, want := range []string{hybrid, classical, hybrid, classical} {
		exchange([]string{hybrid, classical}, want)
	}
	exchange([]string{hybrid}, hybrid)
	exchange([]string{hybrid}, "")
	exchange([]string{classical}, classical)
	s = s.fresh(t)
	hostKey = nil
	exchange([]string{hybrid}, hybrid)
}
