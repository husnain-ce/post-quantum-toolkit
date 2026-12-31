// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package sshd holds SSH servers which refuse every login.
//
// For ssh.pq.default the client is OpenSSH_10.6p1 with its compiled defaults
// (ssh -G -F /dev/null -T localhost). In order of preference these are:
//
//	mlkem768x25519-sha256
//	sntrup761x25519-sha512
//	sntrup761x25519-sha512@openssh.com
//	curve25519-sha256
//	curve25519-sha256@libssh.org
//	ecdh-sha2-nistp256
//	ecdh-sha2-nistp384
//	ecdh-sha2-nistp521
//	diffie-hellman-group-exchange-sha256
//	diffie-hellman-group16-sha512
//	diffie-hellman-group18-sha512
//	diffie-hellman-group14-sha256
//
// The client's order decides among shared names (RFC 4253 section 7.1).
// A match counts only if key exchange completes, before user authentication.
package sshd

import (
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const (
	mlkem   = ssh.KeyExchangeMLKEM768X25519
	curve   = ssh.KeyExchangeCurve25519
	sha1KEX = ssh.InsecureKeyExchangeDH14SHA1
	sntrup  = "sntrup761x25519-sha512"
)

type profile struct {
	kex           []string
	rsaSignatures []string // otherwise Ed25519
	version       string
	notice        string
	delay         time.Duration
	earlyDrops    bool
	failExchange  bool
}

// All returns this family's scenarios.
func All() []play.Scenario {
	hybrid := []string{mlkem, curve}
	servers := []play.Scenario{
		scenario(500, "ssh-mlkem", "ML-KEM ahead of Curve25519",
			"A refused login can follow a successful hybrid exchange. Check which exchange finished before reporting a failure.",
			profile{kex: hybrid}),
		scenario(501, "ssh-sntrup", "The registered sntrup name",
			"Looking only for the older OpenSSH spelling misses this offer. The server disconnects before the exchange can finish.",
			profile{kex: []string{sntrup}, failExchange: true}),
		scenario(502, "ssh-sntrup-openssh", "The older OpenSSH sntrup name",
			"The name ending in @openssh.com also denotes a hybrid exchange. This server advertises it but cannot complete it.",
			profile{kex: []string{sntrup + "@openssh.com"}, failExchange: true}),
		scenario(503, "ssh-classical", "Curve25519 and a strict key exchange marker",
			"The name starting with kex-strict signals a protocol extension. Curve25519 is the only exchange on this list.",
			profile{kex: []string{curve}}),
		scenario(504, "ssh-mlkem-last", "ML-KEM at the end of the exchange list",
			"The client decides the order among shared exchanges. Reading the server's order alone would predict Curve25519 for OpenSSH.",
			profile{kex: []string{curve, mlkem}}),
		scenario(505, "ssh-sha1-mixed", "SHA-1 alongside hybrid key exchange",
			"A hybrid connection can hide an older option. A client that asks only for group 14 with SHA-1 can still use it.",
			profile{kex: []string{mlkem, curve, sha1KEX}}),
		scenario(506, "ssh-sha1-only", "Only SHA-1 key exchange",
			"A default OpenSSH client has no exchange in common with this server. A client offering group 14 with SHA-1 can still connect.",
			profile{kex: []string{sha1KEX}}),
		scenario(507, "ssh-rsa-mixed", "One RSA host key with SHA-1 and SHA-2 signatures",
			"A client may see only an RSA signature with SHA-256. The same key can also sign with SHA-1 when a client requests ssh-rsa.",
			profile{kex: hybrid, rsaSignatures: []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA}}),
		scenario(508, "ssh-rsa-sha2", "RSA host signatures with SHA-2 only",
			"The RSA public key still carries the ssh-rsa format label. Reading that label as a signature choice would give a false SHA-1 warning.",
			profile{kex: hybrid, rsaSignatures: []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}}),
		scenario(509, "ssh-notice", "Two lines before the SSH version",
			"RFC 4253 section 4.2 allows a server to send notices before its version. Stopping at the welcome text misses a working hybrid exchange.",
			profile{kex: hybrid, notice: "Welcome to the test service.\r\nLogins are disabled.\r\n"}),
		scenario(510, "ssh-old-version", "An old version string with ML-KEM",
			"A version string can survive a software change. Ruling out ML-KEM from the banner alone misses a working exchange.",
			profile{kex: hybrid, version: "SSH-2.0-OpenSSH_7.6p1"}),
		scenario(511, "ssh-modern-version", "A recent version string with classical exchanges",
			"A recent version string can hide a restricted configuration. This server offers only group 14, including its SHA-1 variant.",
			profile{kex: []string{ssh.KeyExchangeDH14SHA256, sha1KEX}, version: "SSH-2.0-OpenSSH_10.6p1"}),
		scenario(512, "ssh-mlkem-fails", "ML-KEM fails after negotiation",
			"The names match, but the server disconnects when the client sends its key share. Reporting support from the list alone would be wrong.",
			profile{kex: []string{mlkem}, failExchange: true}),
		scenario(513, "ssh-slow-banner", "A two-second wait for the SSH version",
			"A short timeout misses the server's hybrid exchange. Allow two seconds per connection for the version line alone.",
			profile{kex: hybrid, delay: 2 * time.Second}),
		scenario(514, "ssh-early-drops", "Intermittent drops before the SSH version",
			"A busy server may close a connection before sending any bytes. A retry can reveal which exchanges it accepts.",
			profile{kex: hybrid, earlyDrops: true}),
	}
	return append(servers, offerPairs()...)
}

func scenario(number int, id, title, teaches string, p profile) play.Scenario {
	return play.Scenario{
		Number: number, ID: id, Family: "ssh", Protocol: play.SSH,
		Title: title, Teaches: teaches, Facts: p.facts(), New: p.newHandler,
	}
}

func (p profile) facts() []play.Fact {
	pq := play.Fact{Question: play.QSSHPQ, Answer: play.No, Why: "The server offers only classical exchanges."}
	preferred := play.Fact{Question: play.QSSHPQFirst, Answer: play.No, Why: "OpenSSH 10.6p1 selects " + p.kex[0] + "."}
	kem := play.Fact{Question: play.QSSHMLKEM, Answer: play.No, Why: "The exchange list omits mlkem768x25519-sha256."}
	ntru := play.Fact{Question: play.QSSHSntrup, Answer: play.No, Why: "Neither spelling of sntrup761x25519 appears in the exchange list."}
	sha1 := play.Fact{Question: play.QSSHSHA1, Answer: play.No, Why: "None of the offered key exchanges uses SHA-1."}
	rsa := play.Fact{Question: play.QSSHHostRSA1, Answer: play.No, Why: "The server offers only Ed25519 host signatures."}

	switch {
	case p.failExchange:
		pq.Why = "The server disconnects before completing its only advertised exchange."
		preferred.Why = "OpenSSH 10.6p1 can select " + p.kex[0] + " but the server ends the exchange."
		if p.kex[0] == mlkem {
			kem.Why = "The server sends a key exchange failure after receiving the ML-KEM share."
		} else {
			ntru.Why = "The server lists " + p.kex[0] + " but sends a key exchange failure after the proposals."
		}
	case slices.Contains(p.kex, mlkem):
		pq.Answer, pq.Why = play.Yes, "The server completes a hybrid ML-KEM and X25519 exchange."
		preferred.Answer, preferred.Why = play.Yes, "OpenSSH 10.6p1 prefers ML-KEM over Curve25519 and the server accepts it."
		kem.Answer, kem.Why = play.Yes, "A client offering only mlkem768x25519-sha256 reaches user authentication."
	case len(p.kex) == 1 && p.kex[0] == sha1KEX:
		preferred.Why = "OpenSSH 10.6p1 omits the server's only exchange, diffie-hellman-group14-sha1."
	}
	if slices.Contains(p.kex, sha1KEX) {
		sha1.Answer, sha1.Why = play.Yes, "The server completes diffie-hellman-group14-sha1 when offered alone."
	}
	if slices.Contains(p.rsaSignatures, ssh.KeyAlgoRSA) {
		rsa.Answer, rsa.Why = play.Yes, "The same RSA key signs with ssh-rsa as well as rsa-sha2-256 and rsa-sha2-512."
	} else if len(p.rsaSignatures) > 0 {
		rsa.Why = "The server offers only rsa-sha2-256 and rsa-sha2-512 for its RSA key."
	}
	return []play.Fact{pq, preferred, kem, ntru, sha1, rsa}
}
