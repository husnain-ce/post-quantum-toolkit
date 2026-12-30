// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlsconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// The lab keeps its signing key private. Make a separate path in memory
// when we need an intermediate that can sign a status for its own leaf.
type identity struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func issue(parent *identity, name string, serial int64, ca bool, kind certificate) (*identity, error) {
	// Only the intermediate key changes. Keep the TLS signing key
	// classical, so the client can reach the certificate check.
	var key crypto.Signer
	var err error
	if kind == mldsaChain {
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(20 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		t.KeyUsage |= x509.KeyUsageCertSign
	} else {
		t.DNSNames = []string{play.Host}
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if parent == nil {
		parent = &identity{t, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent.cert, key.Public(), parent.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &identity{cert, key}, nil
}

func (kind certificate) issue(lab *play.Lab) (tls.Certificate, error) {
	switch kind {
	case stapled, noStaple, completeChain, incompleteChain, mldsaChain:
	default:
		return lab.Cert(kind.spec())
	}
	root, err := issue(nil, "Playground test root", 1, true, "")
	if err != nil {
		return tls.Certificate{}, err
	}
	issuer, err := issue(root, "Playground test intermediate", 2, true, kind)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := issue(issuer, play.Host, 3, false, "")
	if err != nil {
		return tls.Certificate{}, err
	}
	pair := tls.Certificate{
		Certificate: [][]byte{leaf.cert.Raw, issuer.cert.Raw, root.cert.Raw},
		PrivateKey:  leaf.key, Leaf: leaf.cert,
	}
	if kind == incompleteChain {
		pair.Certificate = pair.Certificate[:1]
	}
	if kind == stapled {
		now := time.Now()
		pair.OCSPStaple, err = ocsp.CreateResponse(issuer.cert, issuer.cert, ocsp.Response{
			Status: ocsp.Good, SerialNumber: leaf.cert.SerialNumber, IssuerHash: crypto.SHA256,
			ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour),
		}, issuer.key)
	}
	return pair, err
}
