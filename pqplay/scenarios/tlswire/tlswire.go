// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package tlswire holds TLS servers where the details of a handshake
// matter to the answer a client gets.
package tlswire

import (
	"crypto/tls"
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func yes(q play.Question, why string) play.Fact {
	return play.Fact{Question: q, Answer: play.Yes, Why: why}
}

func no(q play.Question, why string) play.Fact {
	return play.Fact{Question: q, Answer: play.No, Why: why}
}

func wire(number int, id, title, teaches string, s server, facts ...play.Fact) play.Scenario {
	return play.Scenario{
		Number: number, ID: "wire-" + id, Family: "wire", Protocol: play.TLS,
		Title: title, Teaches: teaches, New: s.start, Facts: slices.Clone(facts),
	}
}

var (
	supportsHybrid   = yes(play.QPQ, "A client offering only X25519MLKEM768 completes the handshake.")
	defaultHybrid    = yes(play.QPQDefault, "With both shares present the server uses X25519MLKEM768.")
	retryHybrid      = yes(play.QPQRetry, "Given just the X25519 share, the server asks for the listed X25519MLKEM768 share.")
	noRetry          = no(play.QPQRetry, "The server only uses the hybrid if its share is already present.")
	acceptsClassical = no(play.QPQOnly, "An X25519-only client completes the handshake.")
	acceptsX         = yes(play.QX25519, "X25519 works on its own.")
	acceptsHybrid    = yes(play.QX25519MLKEM, "X25519MLKEM768 works on its own.")
	noHybrid         = no(play.QX25519MLKEM, "An offer of X25519MLKEM768 alone gets a fatal alert.")
	onlyClassical    = no(play.QPQ, "Only X25519 completes a handshake.")
	defaultX         = no(play.QPQDefault, "With both shares present the server selects X25519.")
)

// All returns this family's scenarios. The default offer includes shares
// for X25519MLKEM768 and X25519 in that order, and lists P-256 and P-384.
func All() []play.Scenario {
	ordinary := []play.Fact{supportsHybrid, defaultHybrid, retryHybrid, acceptsClassical, acceptsHybrid, acceptsX}
	list := []play.Scenario{
		wire(200, "prefer-x25519", "X25519 wins when both shares arrive",
			"A classical result can hide hybrid support. Offering the hybrid alone reveals it.",
			server{serve: choose(func(h hello) tls.CurveID {
				if h.sent(tls.X25519) {
					return tls.X25519
				}
				return shareOnly(h)
			})},
			supportsHybrid, defaultX, noRetry, acceptsClassical, acceptsHybrid, acceptsX),

		wire(201, "retry-hybrid", "A second chance to send the hybrid share",
			"A client can start with a classical share and still finish with a hybrid exchange. Read the retry before reporting the result.",
			server{}, ordinary...),

		wire(202, "share-only", "The hybrid share must arrive with the offer",
			"Two servers can agree on the default offer and differ for clients that list the hybrid without sending its share.",
			server{serve: choose(shareOnly)},
			supportsHybrid, defaultHybrid, noRetry, acceptsClassical, acceptsHybrid, acceptsX),

		wire(203, "retry-p256", "A retry for P-256",
			"A retry need not seek a hybrid share. Check which group the server names.",
			server{serve: choose(func(h hello) tls.CurveID {
				if h.lists(tls.CurveP256) {
					return tls.CurveP256
				}
				return shareOnly(h)
			})},
			supportsHybrid, no(play.QPQDefault, "The server asks for P-256 even with both default shares present."),
			no(play.QPQRetry, "When the hybrid share is missing the server can ask for P-256 but never for the hybrid."),
			acceptsClassical, acceptsHybrid, acceptsX, yes(play.QP256, "P-256 works on its own.")),

		wire(204, "failed-retry", "The requested hybrid exchange fails",
			"A HelloRetryRequest names a group the server cannot finish using. Counting the request as success overstates support.",
			server{serve: failedRetry(hybrid)},
			onlyClassical, defaultX, retryHybrid, acceptsClassical, noHybrid, acceptsX),

		wire(205, "draft-retry", "A request for the withdrawn Kyber draft",
			"Only a client listing X25519Kyber768Draft00 sees the old request. That request proves neither a completed exchange nor support for X25519MLKEM768.",
			server{serve: failedRetry(draft)},
			onlyClassical, defaultX,
			yes(play.QPQRetry, "With only X25519 shared, the server asks for the withdrawn hybrid 0x6399 if listed."),
			acceptsClassical, noHybrid, acceptsX),

		wire(206, "split-records", "One ServerHello in three TLS records",
			"The handshake header itself crosses a record boundary. Reading one record misses the chosen group.",
			server{serve: split(true)}, ordinary...),

		wire(207, "split-writes", "One TLS record in several writes",
			"A read can end inside a record header. A client needs the whole ServerHello to identify the exchange.",
			server{serve: split(false)}, ordinary...),

		wire(208, "grease", "Reserved values trigger a refusal",
			"This server rejects GREASE values that it should ignore. A refusal can depend on a reserved value even when the requested group works.",
			server{serve: front(rejectGREASE)}, supportsHybrid,
			yes(play.QPQDefault, "The client meant here sends the lab's default offer, which has no GREASE values, and gets X25519MLKEM768. A browser that adds them, as Chrome does, is refused."),
			retryHybrid, acceptsClassical, acceptsHybrid, acceptsX),

		wire(209, "signatures", "Two signing keys on the same server",
			"One client can see an ECDSA key and another an RSA key. Neither key tells you which key exchange the server accepts.",
			server{tls12: true, certs: signatureChoices, groups: []tls.CurveID{hybrid, tls.X25519, tls.CurveP256}},
			supportsHybrid, defaultHybrid, retryHybrid, acceptsClassical, acceptsHybrid, acceptsX,
			yes(play.QTLS12, "TLS 1.2 works with either signing key."),
			no(play.QCertPQ, "The lab authority signs both certificates with ECDSA."),
			no(play.QCertWeakKey, "The RSA certificate uses a 2048-bit key.")),

		wire(210, "server-name", "The named host chooses the hybrid",
			"Leaving out the server name reaches the classical fallback. Check the name the client actually sent.",
			server{serve: byName}, supportsHybrid,
			yes(play.QPQDefault, "The default client sends the lab host name and gets X25519MLKEM768."),
			retryHybrid, acceptsClassical, acceptsHybrid, acceptsX),

		wire(211, "large-chain", "A certificate chain over 48 KiB",
			"Many names make this valid certificate chain span several records. Stopping at a short byte limit can hide a working exchange.",
			server{certs: largeChain}, supportsHybrid, defaultHybrid, retryHybrid, acceptsClassical, acceptsHybrid, acceptsX,
			yes(play.QCertName, "The lab host is among the names on the leaf certificate.")),

		wire(212, "ticket", "A ticket changes the next handshake",
			"A resumed TLS 1.2 session omits the key exchange messages. Use a fresh connection without a ticket to see the full handshake.",
			server{tls12: true, tickets: true}, supportsHybrid, defaultHybrid, retryHybrid, acceptsClassical, acceptsHybrid, acceptsX,
			yes(play.QTLS12, "A TLS 1.2 client can complete a handshake and resume it with a ticket.")),

		wire(213, "require-share", "The hybrid is compulsory and there is no retry",
			"Requiring a hybrid exchange does not promise a retry. Even a client that lists the right group can be turned away.",
			server{serve: choose(func(h hello) tls.CurveID {
				if h.sent(hybrid) {
					return hybrid
				}
				return 0
			})},
			supportsHybrid, defaultHybrid, no(play.QPQRetry, "A missing hybrid share causes a fatal alert."),
			yes(play.QPQOnly, "A classical share alone cannot meet the requirement for X25519MLKEM768."),
			acceptsHybrid, no(play.QX25519, "An offer of X25519 alone gets a fatal alert.")),
	}
	return slices.Concat(list, pureScenarios(), legacyScenarios())
}
