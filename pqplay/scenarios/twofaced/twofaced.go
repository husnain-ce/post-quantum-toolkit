// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package twofaced models services whose answers depend on the offer or
// the connection. Support needs one completed exchange. Where the same
// ordinary offer gets both outcomes, there is no single default to score.
package twofaced

import (
	"crypto/tls"
	"fmt"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// All returns this family's scenarios.
func All() []play.Scenario {
	return []play.Scenario{
		{
			Number: 600, ID: "two-legacy-list", Family: "two", Protocol: play.TLS,
			Title:   "Old TLS versions need a longer cipher list",
			Teaches: "A single cipher can draw a version alert even when an older browser can connect. Keep the version fixed and vary the cipher list.",
			Facts: []play.Fact{
				{Question: play.QTLS10, Answer: play.Yes, Why: "A TLS 1.0 client offering both AES-CBC sizes with ECDHE and ECDSA completes the handshake."},
				{Question: play.QTLS11, Answer: play.Yes, Why: "A TLS 1.1 client completes the handshake when it offers both AES-CBC sizes with ECDHE and ECDSA."},
				{Question: play.QPQDefault, Answer: play.Yes, Why: "An ordinary client negotiates TLS 1.3 with X25519MLKEM768."},
			},
			New: legacyList,
		},
		{
			Number: 601, ID: "two-named-host", Family: "two", Protocol: play.TLS,
			Title:   "Only a named host offers hybrid exchange",
			Teaches: "A connection to the address without a server name reaches the classical service. That can hide what a visitor to the named site gets.",
			Facts: []play.Fact{
				{Question: play.QPQDefault, Answer: play.Yes, Why: "The ordinary client sends the server name and negotiates X25519MLKEM768."},
				{Question: play.QPQ, Answer: play.Yes, Why: "Adding the server name to the same offer changes the exchange from X25519 to hybrid."},
				{Question: play.QX25519MLKEM, Answer: play.Yes, Why: "A named connection completes with just X25519MLKEM768."},
				{Question: play.QPQOnly, Answer: play.No, Why: "An X25519-only client also connects to the named host."},
			},
			New: routeTLS(func(h *tls.ClientHelloInfo) bool { return h.ServerName != "" }),
		},
		{
			Number: 602, ID: "two-single-version", Family: "two", Protocol: play.TLS,
			Title:   "Offering TLS 1.2 changes the TLS 1.3 exchange",
			Teaches: "Testing one version at a time finds hybrid support. A browser that also offers TLS 1.2 gets a classical exchange even though it negotiates TLS 1.3.",
			Facts: []play.Fact{
				{Question: play.QPQDefault, Answer: play.No, Why: "With both versions and both shares on offer the server selects X25519."},
				{Question: play.QPQ, Answer: play.Yes, Why: "Removing TLS 1.2 from the offer gives a completed hybrid exchange."},
				{Question: play.QX25519MLKEM, Answer: play.Yes, Why: "A client offering TLS 1.3 and X25519MLKEM768 alone connects."},
				{Question: play.QPQOnly, Answer: play.No, Why: "An X25519-only client completes TLS 1.3 too."},
			},
			New: routeTLS(func(h *tls.ClientHelloInfo) bool {
				return len(h.SupportedVersions) == 1 && h.SupportedVersions[0] == tls.VersionTLS13
			}),
		},
		{
			Number: 603, ID: "two-four-connections", Family: "two", Protocol: play.TLS,
			Title:   "Hybrid exchange stops after four connections",
			Teaches: "The order of the checks matters. A tool that spends four connections on other questions can miss hybrid support entirely.",
			Facts: []play.Fact{
				{Question: play.QPQ, Answer: play.Yes, Why: "The ordinary offer gets hybrid exchange on connections one to four and X25519 thereafter."},
				{Question: play.QX25519MLKEM, Answer: play.Yes, Why: "A client offering just X25519MLKEM768 succeeds on connections one to four."},
				{Question: play.QPQOnly, Answer: play.No, Why: "An X25519-only offer succeeds even after the change."},
			},
			New: sequenceTLS(func(n uint64) bool { return n <= 4 }),
		},
		{
			Number: 604, ID: "two-alternating-tls", Family: "two", Protocol: play.TLS,
			Title:   "The same TLS offer gets alternating replies",
			Teaches: "One completed handshake describes just one connection. Repeating the same offer reveals two different choices of group.",
			Facts: []play.Fact{
				{Question: play.QPQ, Answer: play.Yes, Why: "An ordinary client gets X25519MLKEM768 on odd connections and X25519 on even ones."},
				{Question: play.QX25519MLKEM, Answer: play.Yes, Why: "Offering only X25519MLKEM768 succeeds on every other connection."},
				{Question: play.QPQOnly, Answer: play.No, Why: "A client offering only X25519 completes on either turn."},
			},
			New: sequenceTLS(func(n uint64) bool { return n%2 == 1 }),
		},
		{
			Number: 605, ID: "two-alternating-ssh", Family: "two", Protocol: play.SSH,
			Title:   "The SSH key exchange list changes between connections",
			Teaches: "Reading one list can miss a working hybrid exchange. Reconnect with the same preferences and check which exchange completes.",
			Facts: []play.Fact{
				{Question: play.QSSHPQ, Answer: play.Yes, Why: "The same SSH client can complete a hybrid exchange on odd connections and a classical one on even connections."},
				{Question: play.QSSHMLKEM, Answer: play.Yes, Why: "A client offering only mlkem768x25519-sha256 reaches user authentication on odd connections."},
			},
			New: alternatingSSH,
		},
		{
			Number: 606, ID: "two-mail-name", Family: "two", Protocol: play.SMTP,
			Title:   "STARTTLS depends on the sender’s name",
			Teaches: "A bare name in EHLO hides STARTTLS. Try a fully qualified name and check that the upgrade completes.",
			Facts: []play.Fact{
				{Question: play.QStartTLS, Answer: play.Yes, Why: "EHLO sender.example gets a STARTTLS offer and a working upgrade."},
				{Question: play.QPQ, Answer: play.Yes, Why: "After EHLO sender.example and STARTTLS the ordinary TLS offer completes with X25519MLKEM768."},
			},
			New: mail(true, true),
		},
		{
			Number: 607, ID: "two-retry-close", Family: "two", Protocol: play.TLS,
			Title:   "The connection closes after a hybrid retry request",
			Teaches: "A request for another share does not prove that the retry works. Sending the hybrid share up front takes a different path.",
			Facts: []play.Fact{
				{Question: play.QPQRetry, Answer: play.Yes, Why: "Listing X25519MLKEM768 but sending only an X25519 share elicits a request for the hybrid share before the connection closes."},
				{Question: play.QPQDefault, Answer: play.Yes, Why: "The ordinary client sends both shares and completes with X25519MLKEM768 without a retry."},
				{Question: play.QPQOnly, Answer: play.No, Why: "A client listing just X25519 completes without a retry."},
			},
			New: retryClose,
		},
		alertTwin(608, "two-alert-a", "two-alert-b", true),
		alertTwin(609, "two-alert-b", "two-alert-a", false),
		silentTwin(610, "two-silent-a", "two-silent-b", true),
		silentTwin(611, "two-silent-b", "two-silent-a", false),
		mailTwin(612, "two-mail-a", "two-mail-b", true),
		mailTwin(613, "two-mail-b", "two-mail-a", false),
	}
}

func alertTwin(number int, id, twin string, allow12 bool) play.Scenario {
	return play.Scenario{
		Number: number, ID: id, Twin: twin, Family: "two", Protocol: play.TLS,
		Title:   "A version alert before cipher selection",
		Teaches: "Even an offer with no usable cipher gets the same version alert. The gateway gives it before the server sees the offer. For the address a client reaches, that is a refusal of TLS 1.2, whatever the server behind it would do.",
		Facts: []play.Fact{
			{Question: play.QTLS12, Answer: play.No, Why: fmt.Sprintf("The gateway answers every offer below TLS 1.3 with a protocol_version alert, so no TLS 1.2 client connects. The same holds for %s, where the server behind it differs.", twin)},
			{Question: play.QTLS13, Answer: play.Yes, Why: "A TLS 1.3-only handshake completes through the gateway."},
		},
		New: versionGate(allow12),
	}
}

func silentTwin(number int, id, twin string, allowRSA bool) play.Scenario {
	return play.Scenario{
		Number: number, ID: id, Twin: twin, Family: "two", Protocol: play.TLS,
		Title:   "Silence on offers of RSA key transport with AES-128-GCM",
		Teaches: "A dropped connection gives no answer about the server behind the filter. Add TLS_RSA_WITH_AES_128_GCM_SHA256 to a working offer and the connection goes silent.",
		Facts: []play.Fact{
			{Question: play.QStaticRSA, Answer: play.Unknown, Why: fmt.Sprintf("Here and in %s the filter drops every offer of the one RSA transport suite that distinguishes the two servers.", twin)},
			{Question: play.QTLS12, Answer: play.Yes, Why: "TLS 1.2 with ECDHE-RSA and AES-128-GCM completes without the blocked suite."},
		},
		New: cipherGate(allowRSA),
	}
}

func mailTwin(number int, id, twin string, hybrid bool) play.Scenario {
	return play.Scenario{
		Number: number, ID: id, Twin: twin, Family: "two", Protocol: play.SMTP,
		Title:   "A named sender sees STARTTLS but cannot upgrade",
		Teaches: "The sender’s name changes the list of mail extensions. Even when STARTTLS appears, a 454 reply prevents any check of the TLS service.",
		Facts: []play.Fact{
			{Question: play.QStartTLS, Answer: play.No, Why: "A qualified EHLO name gets the offer but every advertised upgrade ends with 454."},
			{Question: play.QPQ, Answer: play.Unknown, Why: fmt.Sprintf("No client reaches TLS here or in %s, although only one of the two services supports hybrid exchange.", twin)},
		},
		New: mail(false, hybrid),
	}
}
