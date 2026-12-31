// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func alternatingSSH(*play.Lab) (play.Handler, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	var count atomic.Uint64
	return play.HandlerFunc(func(c net.Conn) {
		kex := []string{ssh.KeyExchangeCurve25519}
		if count.Add(1)%2 == 1 {
			kex = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}
		}
		cfg := &ssh.ServerConfig{
			Config: ssh.Config{KeyExchanges: kex},
			PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
				return nil, errors.New("login disabled")
			},
		}
		cfg.AddHostKey(signer)
		// Key exchange completes before authentication, which always fails.
		ssh.NewServerConn(c, cfg)
	}), nil
}
