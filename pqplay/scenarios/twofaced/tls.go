// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"bytes"
	"crypto/tls"
	"net"
	"slices"
	"sync/atomic"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type factory = func(*play.Lab) (play.Handler, error)

func serverConfig(lab *play.Lab, key string) (*tls.Config, error) {
	cert, err := lab.Cert(play.CertSpec{Key: key})
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		SessionTicketsDisabled: true,
	}, nil
}

type tlsServer struct{ config *tls.Config }

func (s tlsServer) Serve(c net.Conn) {
	conn := tls.Server(c, s.config)
	if conn.Handshake() == nil {
		conn.Close()
	}
}

func classical(config *tls.Config) *tls.Config {
	c := config.Clone()
	c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	return c
}

func legacyList(lab *play.Lab) (play.Handler, error) {
	modern, err := serverConfig(lab, "")
	if err != nil {
		return nil, err
	}
	legacy := modern.Clone()
	legacy.MinVersion = tls.VersionTLS10
	legacy.CipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	}
	modern.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.Contains(h.SupportedVersions, tls.VersionTLS13) &&
			!slices.Contains(h.SupportedVersions, tls.VersionTLS12) &&
			slices.Contains(h.CipherSuites, legacy.CipherSuites[0]) &&
			slices.Contains(h.CipherSuites, legacy.CipherSuites[1]) {
			return legacy, nil
		}
		return nil, nil
	}
	return tlsServer{modern}, nil
}

func routeTLS(useHybrid func(*tls.ClientHelloInfo) bool) factory {
	return func(lab *play.Lab) (play.Handler, error) {
		hybrid, err := serverConfig(lab, "")
		if err != nil {
			return nil, err
		}
		plain := classical(hybrid)
		hybrid.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if useHybrid(h) {
				return nil, nil
			}
			return plain, nil
		}
		return tlsServer{hybrid}, nil
	}
}

func sequenceTLS(useHybrid func(uint64) bool) factory {
	return func(lab *play.Lab) (play.Handler, error) {
		hybrid, err := serverConfig(lab, "")
		if err != nil {
			return nil, err
		}
		plain := classical(hybrid)
		var count atomic.Uint64
		return play.HandlerFunc(func(c net.Conn) {
			cfg := plain
			if useHybrid(count.Add(1)) {
				cfg = hybrid
			}
			tlsServer{cfg}.Serve(c)
		}), nil
	}
}

// Go emits the complete HelloRetryRequest in one plaintext handshake record.
// Let it choose the group and construct the message. End the connection
// immediately after that record, before the compatibility change_cipher_spec.
type stopOnRetry struct{ net.Conn }

func (c stopOnRetry) Write(p []byte) (int, error) {
	// RFC 8446 §4.1.3, after the record and handshake headers and legacy_version.
	const random = "\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91" +
		"\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"
	n, err := c.Conn.Write(p)
	if n >= 11+len(random) && p[0] == 22 && p[5] == 2 && bytes.HasPrefix(p[11:], []byte(random)) {
		c.Close()
	}
	return n, err
}

func retryClose(lab *play.Lab) (play.Handler, error) {
	cfg, err := serverConfig(lab, "")
	if err != nil {
		return nil, err
	}
	return play.HandlerFunc(func(c net.Conn) { tlsServer{cfg}.Serve(stopOnRetry{c}) }), nil
}

// Only pass explicit TLS 1.3 offers to the origin. With either minimum
// version they negotiate 1.3 or fail there, never falling back to 1.2.
func versionGate(allow12 bool) factory {
	return func(lab *play.Lab) (play.Handler, error) {
		origin, err := serverConfig(lab, "")
		if err != nil {
			return nil, err
		}
		if !allow12 {
			origin.MinVersion = tls.VersionTLS13
		}
		gate := origin.Clone()
		gate.MinVersion = tls.VersionTLS13
		origin.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			// Without supported_versions (43), Go infers a list from legacy_version.
			if slices.Contains(h.Extensions, 43) && slices.Contains(h.SupportedVersions, tls.VersionTLS13) {
				return nil, nil
			}
			return gate, nil
		}
		return tlsServer{origin}, nil
	}
}

func cipherGate(allowRSA bool) factory {
	return func(lab *play.Lab) (play.Handler, error) {
		origin, err := serverConfig(lab, "rsa2048")
		if err != nil {
			return nil, err
		}
		origin.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
		const transport = tls.TLS_RSA_WITH_AES_128_GCM_SHA256
		if allowRSA {
			origin.CipherSuites = append(origin.CipherSuites, transport)
		}
		origin.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			// Drop mixed offers too. Otherwise a client without a shared
			// ECDHE group could still negotiate the transport suite.
			if slices.Contains(h.CipherSuites, transport) {
				h.Conn.Close()
				return nil, net.ErrClosed
			}
			return nil, nil
		}
		return tlsServer{origin}, nil
	}
}
