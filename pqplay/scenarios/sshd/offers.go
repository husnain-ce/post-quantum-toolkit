// SPDX-License-Identifier: Apache-2.0 OR MIT

package sshd

import (
	"golang.org/x/crypto/ssh"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Each pair differs by one name. The server sends its lists and then
// disconnects. Only the offer is scored, never a completed exchange.
func offerPairs() []play.Scenario {
	base := failedExchange(curve, ssh.KeyExchangeDH14SHA256)
	cbc, dsa, short, ed, rsa, group1 := base, base, base, base, base, base
	cbc.CipherCS = []string{ssh.CipherAES128CTR, ssh.InsecureCipherAES128CBC}
	cbc.CipherSC = cbc.CipherCS
	dsa.HostKeys = []string{ssh.KeyAlgoED25519, ssh.InsecureKeyAlgoDSA}
	short.MACCS = []string{ssh.HMACSHA256, ssh.InsecureHMACSHA196}
	short.MACSC = short.MACCS
	rsa.HostKeys = []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	ed.HostKeys = []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoED25519}
	group1.Exchanges = []string{curve, ssh.KeyExchangeDH14SHA256, ssh.InsecureKeyExchangeDH1SHA1}

	return []play.Scenario{
		offer(515, "ssh-cbc", "AES in CBC mode alongside CTR",
			"The server lists CTR ahead of CBC. Reading just the top entry misses a cipher that older clients may request.",
			cbc, play.QSSHAES128CBC, play.Yes, "Both cipher lists include aes128-cbc after aes128-ctr."),
		offer(516, "ssh-no-cbc", "AES in CTR mode only",
			"AES names the cipher. Check the mode before reporting CBC.",
			base, play.QSSHAES128CBC, play.No, "Both directions offer only aes128-ctr."),
		offer(517, "ssh-dsa", "DSA alongside Ed25519",
			"The server advertises DSA after Ed25519, then disconnects. The list proves the offer even though the server never signs anything.",
			dsa, play.QSSHHostDSA, play.Yes, "The host key list includes ssh-dss after ssh-ed25519."),
		offer(518, "ssh-no-dsa", "Ed25519 without DSA",
			"Look for the exact name ssh-dss. An Ed25519 host key alone gives no reason to report DSA.",
			base, play.QSSHHostDSA, play.No, "The only host key name is ssh-ed25519."),
		offer(519, "ssh-short-mac", "A 96-bit message authentication code",
			"The 96 in hmac-sha1-96 is the length of the code in bits. A longer code earlier in the list can hide this shorter option.",
			short, play.QSSHHMACSHA196, play.Yes, "Both message authentication lists include hmac-sha1-96."),
		offer(520, "ssh-no-short-mac", "HMAC with SHA-256 only",
			"SSH lists message authentication codes separately for each direction. Check both lists before ruling out hmac-sha1-96.",
			base, play.QSSHHMACSHA196, play.No, "Both directions offer only hmac-sha2-256."),
		offer(521, "ssh-ed25519", "Ed25519 after two RSA signature choices",
			"Two names describe ways to sign with RSA. Keep reading to find the other kind of host key.",
			ed, play.QSSHHostEd25519, play.Yes, "The host key list ends with ssh-ed25519."),
		offer(522, "ssh-rsa-only", "RSA host keys with Curve25519 key exchange",
			"Curve25519 is a key exchange choice here. Look in the host key list to find out whether the server offers Ed25519.",
			rsa, play.QSSHHostEd25519, play.No, "The host key list contains only rsa-sha2-256 and rsa-sha2-512."),
		offer(523, "ssh-group1", "A 1024-bit group alongside stronger exchanges",
			"Group 1 uses a 1024-bit prime. Its name in the list proves the offer even when the exchange stops before it finishes.",
			group1, play.QSSHGroup1, play.Yes, "The exchange list ends with diffie-hellman-group1-sha1."),
		offer(524, "ssh-no-group1", "Group 14 without group 1",
			"Searching for the text group1 also finds group14. Compare the full exchange name to avoid a false warning.",
			base, play.QSSHGroup1, play.No, "The server offers Curve25519 and group 14 with SHA-256."),
	}
}

func offer(number int, id, title, lesson string, msg proposal, q play.Question, a play.Answer, why string) play.Scenario {
	return play.Scenario{
		Number: number, ID: id, Family: "ssh", Protocol: play.SSH, Title: title, Teaches: lesson,
		Facts: []play.Fact{{Question: q, Answer: a, Why: why}},
		New:   func(*play.Lab) (play.Handler, error) { return msg, nil },
	}
}
