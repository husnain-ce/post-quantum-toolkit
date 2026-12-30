// SPDX-License-Identifier: Apache-2.0 OR MIT

package network

import "github.com/husnain-ce/post-quantum-toolkit/pqplay/play"

// Successful classical handshakes settle these even on the size-limited paths.
func commonFacts() []play.Fact {
	return []play.Fact{
		{Question: play.QTLS12, Answer: play.Yes, Why: "A client offering only TLS 1.2 completes a handshake."},
		{Question: play.QTLS13, Answer: play.Yes, Why: "A small X25519 offer completes a TLS 1.3 handshake."},
		{Question: play.QX25519, Answer: play.Yes, Why: "An offer of X25519 alone succeeds."},
		{Question: play.QP256, Answer: play.Yes, Why: "An offer of P-256 alone succeeds."},
		{Question: play.QPQOnly, Answer: play.No, Why: "A client offering only classical X25519 can connect."},
		{Question: play.QCertName, Answer: play.Yes, Why: "The certificate on a successful connection covers localhost."},
	}
}

// net-alternate, net-runs and net-replaced use these facts directly.
// Repeating the browser offer reveals both choices, so pq.default
// varies visibly and none of the three answers fits.
func supportFacts() []play.Fact {
	return append(commonFacts(),
		play.Fact{Question: play.QPQ, Answer: play.Yes, Why: "At least one machine completes a hybrid handshake."},
		play.Fact{Question: play.QX25519MLKEM, Answer: play.Yes, Why: "An offer of X25519MLKEM768 alone succeeds on the hybrid machine."})
}

func hybridFacts() []play.Fact {
	return append(supportFacts(),
		play.Fact{Question: play.QPQDefault, Answer: play.Yes, Why: "When both shares arrive, the server chooses X25519MLKEM768."},
		play.Fact{Question: play.QPQRetry, Answer: play.Yes, Why: "With the hybrid listed and only an X25519 share, the server asks for the hybrid share."})
}

func classicalFacts() []play.Fact {
	return append(commonFacts(),
		play.Fact{Question: play.QPQ, Answer: play.No, Why: "The server refuses an offer containing only post-quantum groups, even when the network admits it."},
		play.Fact{Question: play.QX25519MLKEM, Answer: play.No, Why: "An admitted offer of X25519MLKEM768 alone gets a handshake failure."},
		play.Fact{Question: play.QPQDefault, Answer: play.No, Why: "With both shares present the server selects X25519."},
		play.Fact{Question: play.QPQRetry, Answer: play.No, Why: "With the hybrid listed and only an X25519 share, the server uses X25519 straight away."})
}

func sizeFacts(twin string) []play.Fact {
	why := "The limit hides every complete hybrid offer, just as on " + twin + "."
	return append(commonFacts(),
		play.Fact{Question: play.QPQ, Answer: play.Unknown, Why: why},
		play.Fact{Question: play.QX25519MLKEM, Answer: play.Unknown, Why: why},
		play.Fact{Question: play.QPQDefault, Answer: play.Unknown, Why: "The browser's two shares put its hello over the limit here and on " + twin + "."},
		play.Fact{Question: play.QPQRetry, Answer: play.No, Why: "A small hello listing the hybrid with just an X25519 share gets X25519 without a retry."})
}

func busyFacts(twin string) []play.Fact {
	why := "Here and on " + twin + ", the gateway returns an internal error before the offer reaches the server."
	return []play.Fact{
		{Question: play.QPQ, Answer: play.Unknown, Why: why},
		{Question: play.QX25519MLKEM, Answer: play.Unknown, Why: why},
		{Question: play.QPQDefault, Answer: play.Unknown, Why: why},
		{Question: play.QPQRetry, Answer: play.Unknown, Why: why},
	}
}
