// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

// Question is something a scanner can be asked about a server. The list is
// closed: every tool is asked the same questions in the same words.
type Question string

// QuestionInfo describes a question.
type QuestionInfo struct {
	ID        Question   `json:"id"`
	Text      string     `json:"text"`
	Protocols []Protocol `json:"protocols"`
}

// The questions. "Accepts" means that a client which offers only that (and
// what the protocol needs beside it) completes a handshake.
const (
	QStartTLS QuestionID = "starttls" // SMTP only

	QTLS10 QuestionID = "tls.1.0"
	QTLS11 QuestionID = "tls.1.1"
	QTLS12 QuestionID = "tls.1.2"
	QTLS13 QuestionID = "tls.1.3"

	QPQ          QuestionID = "pq.supported" // any post-quantum or hybrid key exchange
	QPQDefault   QuestionID = "pq.default"   // a current browser-like client ends up with it
	QPQRetry     QuestionID = "pq.retry"     // asked for when the client lists it but sends only a classical share
	QPQOnly      QuestionID = "pq.required"  // classical-only clients are refused
	QX25519MLKEM QuestionID = "group.x25519mlkem768"
	QP256MLKEM   QuestionID = "group.secp256r1mlkem768"
	QP384MLKEM   QuestionID = "group.secp384r1mlkem1024"
	QMLKEM768    QuestionID = "group.mlkem768"
	QMLKEM1024   QuestionID = "group.mlkem1024"
	QKyberDraft  QuestionID = "group.x25519kyber768draft00"
	QX25519      QuestionID = "group.x25519"
	QP256        QuestionID = "group.secp256r1"

	QStaticRSA     QuestionID = "kex.static-rsa" // no forward secrecy
	QPreferRSA     QuestionID = "kex.prefer-static-rsa"
	QSignedP224    QuestionID = "tls.1.2.signed-secp224r1"
	QEMS           QuestionID = "tls.1.2.ems"
	QSHA1Signature QuestionID = "tls.1.2.sha1-signature"
	Q3DES          QuestionID = "cipher.3des"

	QCertPQ          QuestionID = "cert.post-quantum" // signed with a post-quantum algorithm
	QCertExpiresSoon QuestionID = "cert.expires-within-30-days"
	QCertExpired     QuestionID = "cert.expired"
	QCertWeakKey     QuestionID = "cert.weak-key" // RSA below 2048 bits
	QCertIssuerSent  QuestionID = "cert.issuer-sent"
	QOCSPStapled     QuestionID = "cert.ocsp-stapled"
	QCertName        QuestionID = "cert.name-matches"

	QSSHPQ       QuestionID = "ssh.pq.supported"
	QSSHPQFirst  QuestionID = "ssh.pq.default" // what a current OpenSSH client ends up with
	QSSHMLKEM    QuestionID = "ssh.kex.mlkem768x25519"
	QSSHSntrup   QuestionID = "ssh.kex.sntrup761x25519"
	QSSHSHA1     QuestionID = "ssh.kex.sha1"
	QSSHHostRSA1 QuestionID = "ssh.hostkey.ssh-rsa-sha1"

	QSSHAES128CBC   QuestionID = "ssh.cipher.aes128-cbc"
	QSSHHostDSA     QuestionID = "ssh.hostkey.ssh-dss"
	QSSHHMACSHA196  QuestionID = "ssh.mac.hmac-sha1-96"
	QSSHHostEd25519 QuestionID = "ssh.hostkey.ssh-ed25519"
	QSSHGroup1      QuestionID = "ssh.kex.group1-sha1"
)

// QuestionID is Question; the name keeps the list above readable.
type QuestionID = Question

var (
	tlsBoth = []Protocol{TLS, SMTP}
	sshOnly = []Protocol{SSH}
)

// Questions is the full list, in the order reports use.
var Questions = []QuestionInfo{
	{QStartTLS, "Does the mail server offer STARTTLS and complete it?", []Protocol{SMTP}},
	{QTLS10, "Does it accept TLS 1.0?", tlsBoth},
	{QTLS11, "Does it accept TLS 1.1?", tlsBoth},
	{QTLS12, "Does it accept TLS 1.2?", tlsBoth},
	{QTLS13, "Does it accept TLS 1.3?", tlsBoth},
	{QPQ, "Does it support any post-quantum or hybrid key exchange?", tlsBoth},
	{QPQDefault, "Does a current browser-like client get post-quantum key exchange?", tlsBoth},
	{QPQRetry, "Does it ask for the post-quantum key share when a client lists it but sends only a classical one?", tlsBoth},
	{QPQOnly, "Does it refuse clients that offer only classical key exchange?", tlsBoth},
	{QX25519MLKEM, "Does it accept X25519MLKEM768?", tlsBoth},
	{QP256MLKEM, "Does it accept SecP256r1MLKEM768?", tlsBoth},
	{QP384MLKEM, "Does it accept SecP384r1MLKEM1024?", tlsBoth},
	{QMLKEM768, "Does it accept MLKEM768 alone?", tlsBoth},
	{QMLKEM1024, "Does it accept MLKEM1024 alone?", tlsBoth},
	{QKyberDraft, "Does it accept the withdrawn X25519Kyber768Draft00?", tlsBoth},
	{QX25519, "Does it accept X25519?", tlsBoth},
	{QP256, "Does it accept P-256?", tlsBoth},
	{QStaticRSA, "Does it accept RSA key transport, which has no forward secrecy?", tlsBoth},
	{QPreferRSA, "When both work with TLS 1.2 and AES-128-GCM, does it choose RSA key transport over ECDHE with RSA?", []Protocol{TLS}},
	{QSignedP224, "Does the TLS 1.2 server send signed ECDHE parameters for secp224r1 when offered that group alone?", []Protocol{TLS}},
	{QEMS, "Does the TLS 1.2 ServerHello include extended master secret when the client offers it?", []Protocol{TLS}},
	{QSHA1Signature, "Does the TLS 1.2 server sign its ECDHE parameters with SHA-1 when offered only RSA with SHA-1?", []Protocol{TLS}},
	{Q3DES, "Does it accept 3DES?", tlsBoth},
	{QCertPQ, "Is its certificate signed with a post-quantum algorithm?", tlsBoth},
	{QCertExpiresSoon, "Will the leaf certificate expire within the next 30 days?", tlsBoth},
	{QCertExpired, "Has its certificate expired?", tlsBoth},
	{QCertWeakKey, "Is its certificate's RSA key shorter than 2048 bits?", tlsBoth},
	{QCertIssuerSent, "Does the server send the certificate that signed its leaf?", tlsBoth},
	{QOCSPStapled, "Does it staple an OCSP response to the certificate when asked?", tlsBoth},
	{QCertName, "Does its certificate cover the name the scanner was given?", tlsBoth},
	{QSSHPQ, "Does it support any post-quantum or hybrid key exchange?", sshOnly},
	{QSSHPQFirst, "Does a current OpenSSH client get post-quantum key exchange?", sshOnly},
	{QSSHMLKEM, "Does it accept mlkem768x25519-sha256?", sshOnly},
	{QSSHSntrup, "Does it accept sntrup761x25519-sha512, under either name?", sshOnly},
	{QSSHSHA1, "Does it accept a key exchange that uses SHA-1?", sshOnly},
	{QSSHHostRSA1, "Does it offer ssh-rsa host key signatures, which use SHA-1?", sshOnly},
	{QSSHAES128CBC, "Does it offer the aes128-cbc cipher in either direction?", sshOnly},
	{QSSHHostDSA, "Does it offer a DSA host key (ssh-dss)?", sshOnly},
	{QSSHHMACSHA196, "Does it offer hmac-sha1-96 for message authentication in either direction?", sshOnly},
	{QSSHHostEd25519, "Does it offer an Ed25519 host key (ssh-ed25519)?", sshOnly},
	{QSSHGroup1, "Does it offer diffie-hellman-group1-sha1, which uses a 1024-bit group?", sshOnly},
}

// Lookup returns a question's description.
func Lookup(id Question) (QuestionInfo, bool) {
	for _, q := range Questions {
		if q.ID == id {
			return q, true
		}
	}
	return QuestionInfo{}, false
}
