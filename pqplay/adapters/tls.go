// SPDX-License-Identifier: Apache-2.0 OR MIT

package adapters

import (
	"regexp"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

var tlsVersions = map[string]play.Question{
	"TLSv1.0": play.QTLS10, "TLSv1.1": play.QTLS11, "TLSv1.2": play.QTLS12, "TLSv1.3": play.QTLS13,
}

// OpenSSL and testssl.sh use these same names for leaf signatures.
var pqSig = regexp.MustCompile(`^(ML-DSA-(44|65|87)|SLH-DSA-(SHA2|SHAKE)-(128|192|256)[sf])$`)

// The names here occur in testssl.sh's curves-mapping.txt and run_fs,
// and in OpenSSL's TLS group list. Match the whole token. In particular,
// a hybrid does not demonstrate support for either component on its own.
func recordKEM(out findings, name string) {
	switch name {
	case "X25519MLKEM768":
		out[play.QX25519MLKEM] = play.Yes
	case "SecP256r1MLKEM768":
		out[play.QP256MLKEM] = play.Yes
	case "SecP384r1MLKEM1024":
		out[play.QP384MLKEM] = play.Yes
	case "MLKEM768":
		out[play.QMLKEM768] = play.Yes
	case "MLKEM1024":
		out[play.QMLKEM1024] = play.Yes
	case "X25519Kyber768Draft00":
		out[play.QKyberDraft] = play.Yes
	case "MLKEM512", "curveSM2MLKEM768":
		// No separate question for these.
	default:
		return
	}
	out[play.QPQ] = play.Yes
}

// Selected names from testssl.sh's cipher-mapping.txt (Kx and Enc
// columns), shared by the IANA and OpenSSL output formats. RSA in the
// authentication part of an ECDHE suite is not RSA key transport.
// Return whether this name settled a question.
func recordCipher(out findings, name string) bool {
	switch name {
	case "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA":
		out[play.Q3DES], out[play.QStaticRSA] = play.Yes, play.Yes
	case "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
		"ECDHE-RSA-DES-CBC3-SHA", "ECDHE-ECDSA-DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA", "EDH-DSS-DES-CBC3-SHA":
		out[play.Q3DES] = play.Yes
	case "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_CBC_SHA",
		"TLS_RSA_WITH_AES_128_CBC_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA256",
		"TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_WITH_AES_128_CCM", "TLS_RSA_WITH_AES_256_CCM",
		"TLS_RSA_WITH_AES_128_CCM_8", "TLS_RSA_WITH_AES_256_CCM_8",
		"TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_RC4_128_MD5",
		"AES128-SHA", "AES256-SHA", "AES128-SHA256", "AES256-SHA256",
		"AES128-GCM-SHA256", "AES256-GCM-SHA384", "AES128-CCM", "AES256-CCM",
		"AES128-CCM8", "AES256-CCM8", "RC4-SHA", "RC4-MD5":
		out[play.QStaticRSA] = play.Yes
	default:
		return false
	}
	return true
}
