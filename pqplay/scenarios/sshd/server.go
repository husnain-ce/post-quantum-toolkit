// SPDX-License-Identifier: Apache-2.0 OR MIT

package sshd

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type server struct {
	config *ssh.ServerConfig
	notice string
	delay  time.Duration

	mu    sync.Mutex
	drops *rand.Rand
}

func (p profile) newHandler(lab *play.Lab) (play.Handler, error) {
	if p.failExchange {
		return failedExchange(p.kex[0]), nil
	}

	// Use just the lab key. In particular, both RSA profiles can present
	// exactly the same public key while offering different signatures.
	kind := "ed25519"
	if len(p.rsaSignatures) > 0 {
		kind = "rsa2048"
	}
	cert, err := lab.Cert(play.CertSpec{Key: kind})
	if err != nil {
		return nil, err
	}
	key, err := ssh.NewSignerFromKey(cert.PrivateKey)
	if err != nil {
		return nil, err
	}
	if len(p.rsaSignatures) > 0 {
		signer, ok := key.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errors.New("RSA signer cannot select the signature algorithm")
		}
		key, err = ssh.NewSignerWithAlgorithms(signer, p.rsaSignatures)
		if err != nil {
			return nil, err
		}
	}

	config := &ssh.ServerConfig{
		Config:        ssh.Config{KeyExchanges: p.kex},
		ServerVersion: p.version,
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New("logins are disabled")
		},
	}
	config.AddHostKey(key)
	s := &server{config: config, notice: p.notice, delay: p.delay}
	if p.earlyDrops {
		// Only the early closes are seeded. SSH uses its own secure randomness.
		s.drops = rand.New(rand.NewPCG(5, 514))
	}
	return s, nil
}

func (s *server) Serve(c net.Conn) {
	if s.drops != nil {
		s.mu.Lock()
		drop := s.drops.IntN(3) == 0
		s.mu.Unlock()
		if drop {
			return
		}
	}
	time.Sleep(s.delay)
	if s.notice != "" {
		if _, err := io.WriteString(c, s.notice); err != nil {
			return
		}
	}
	if conn, _, _, err := ssh.NewServerConn(c, s.config); err == nil {
		conn.Close()
	}
}
