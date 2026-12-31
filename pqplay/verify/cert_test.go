// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestSignatureIsIndependentOfLeafKey(t *testing.T) {
	lab := labFor(t)
	cfg := config(t, lab, play.CertSpec{})
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	leaf.SignatureAlgorithm = x509.MLDSA44
	der, err := x509.CreateCertificate(rand.Reader, leaf, &x509.Certificate{PublicKey: issuer.Public()}, leaf.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates[0].Certificate[0] = der
	o := observe(t, lab, play.TLS, server(cfg))
	want(t, o, Yes, play.QCertPQ, play.QCertName)
	want(t, o, No, play.QCertWeakKey, play.QCertExpired)
}
