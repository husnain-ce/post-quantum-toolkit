// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package mail holds SMTP servers with and without STARTTLS. Each server
// refuses mail, even after a successful TLS handshake.
package mail

import "github.com/husnain-ce/post-quantum-toolkit/pqplay/play"

type behaviour int

const (
	hybrid behaviour = iota
	classical
	tls12
	plain
	refused
	broken
	multiline
	slow
	lowercase
	offerAgain
	temporary
	otherName
	hideFromLiteral
	noHybridRetry
)

// All returns this family's scenarios.
func All() []play.Scenario {
	return []play.Scenario{
		scenario(400, "hybrid", hybrid, "Hybrid key exchange after EHLO",
			"HELO gives no list of extensions. With EHLO the sender can start TLS and the server will even ask for a missing hybrid key share."),
		scenario(401, "classical", classical, "Classical key exchange with TLS 1.3",
			"A successful upgrade to TLS 1.3 tells you the version alone. Check which group the sender and receiver chose."),
		scenario(402, "tls12", tls12, "STARTTLS with TLS 1.2 only",
			"A sender offering only TLS 1.3 misses a working upgrade. TLS 1.2 works here with classical key exchange."),
		scenario(403, "plain", plain, "No STARTTLS extension",
			"The server answers EHLO but leaves out STARTTLS. A successful SMTP greeting alone says nothing about encryption."),
		scenario(404, "454", refused, "STARTTLS refused with 454",
			"The server advertises STARTTLS but says TLS is temporarily unavailable every time. Counting the offer alone overstates what senders can use."),
		scenario(405, "handshake-fails", broken, "The handshake fails after 220",
			"The server agrees to start TLS and then sends a fatal alert. A sender needs the handshake to finish before it can use the connection."),
		scenario(406, "multiline", multiline, "A greeting on several lines",
			"Read through the final 220 line before sending EHLO. Otherwise a leftover line can be mistaken for the reply to EHLO."),
		scenario(407, "slow", slow, "A three-second greeting delay",
			"Some receivers delay their greeting to deter spam. A short timeout here hides a working hybrid connection."),
		scenario(408, "lowercase", lowercase, "STARTTLS in lower case",
			"SMTP extension names ignore case. A search for capital letters alone misses the upgrade."),
		scenario(409, "offer-again", offerAgain, "STARTTLS advertised inside TLS",
			"The receiver wrongly repeats STARTTLS after the upgrade. A sender should keep using the encrypted connection and skip a second upgrade."),
		scenario(410, "421", temporary, "A temporary 421 greeting",
			"The receiver asks the sender to try again and closes the connection. A later connection reveals the available key exchange."),
		scenario(411, "other-name", otherName, "A certificate for another name",
			"Opportunistic mail delivery can still use hybrid key exchange here. A sender that requires a matching certificate name will stop."),
		scenario(412, "ehlo-name", hideFromLiteral, "STARTTLS hidden from address literals",
			"The receiver hides STARTTLS when EHLO gives a bracketed address. A sender using a host name sees the offer."),
		scenario(413, "no-retry", noHybridRetry, "No request for a missing hybrid share",
			"Some mail senders list a hybrid group but send only a classical key share. They stay on classical key exchange here even though a hybrid share would work."),
	}
}

func scenario(number int, id string, b behaviour, title, teaches string) play.Scenario {
	return play.Scenario{
		Number: number, ID: "mail-" + id, Family: "mail", Protocol: play.SMTP,
		Title: title, Teaches: teaches, Facts: b.facts(), New: b.server,
	}
}

// Without a completed TLS session, only the STARTTLS question is scored.
func (b behaviour) facts() []play.Fact {
	var facts []play.Fact
	add := func(q play.Question, a play.Answer, why string) {
		facts = append(facts, play.Fact{Question: q, Answer: a, Why: why})
	}
	switch b {
	case plain:
		add(play.QStartTLS, play.No, "EHLO omits STARTTLS and the command gets 502.")
		return facts
	case refused:
		add(play.QStartTLS, play.No, "Every attempt to use the advertised extension gets 454.")
		return facts
	case broken:
		add(play.QStartTLS, play.No, "After 220 the server answers the TLS hello with a fatal alert.")
		return facts
	case temporary:
		add(play.QStartTLS, play.Yes, "After one 421 greeting a later connection offers STARTTLS and completes the handshake.")
	case hideFromLiteral:
		add(play.QStartTLS, play.Yes, "With a host name in EHLO the receiver offers STARTTLS and completes the handshake.")
	case otherName:
		add(play.QStartTLS, play.Yes, "The upgrade completes for a sender that accepts the certificate for another name.")
	default:
		add(play.QStartTLS, play.Yes, "EHLO lists STARTTLS and the sender can complete the TLS handshake.")
	}

	add(play.QTLS10, play.No, "A sender offering only TLS 1.0 gets a protocol version alert.")
	add(play.QTLS11, play.No, "A sender offering only TLS 1.1 gets a protocol version alert.")
	add(play.QTLS12, play.Yes, "A sender offering only TLS 1.2 completes the upgrade.")
	if b == tls12 {
		add(play.QTLS13, play.No, "A sender offering only TLS 1.3 gets a protocol version alert.")
	} else {
		add(play.QTLS13, play.Yes, "A sender offering only TLS 1.3 completes the upgrade.")
	}
	add(play.QX25519, play.Yes, "The handshake succeeds with X25519 as the only group.")
	add(play.QP256, play.Yes, "The handshake succeeds with P-256 as the only group.")
	add(play.QPQOnly, play.No, "A sender offering only classical groups can still exchange SMTP commands over TLS.")

	switch b {
	case classical, tls12:
		add(play.QX25519MLKEM, play.No, "An offer of X25519MLKEM768 alone fails.")
		add(play.QPQ, play.No, "The receiver accepts only classical groups.")
		if b == tls12 {
			add(play.QPQDefault, play.No, "The ordinary sender negotiates TLS 1.2, which cannot use the hybrid share.")
			add(play.QPQRetry, play.No, "The receiver stops at TLS 1.2 and cannot send a TLS 1.3 HelloRetryRequest.")
		} else {
			add(play.QPQDefault, play.No, "With both shares available the receiver chooses classical key exchange.")
			add(play.QPQRetry, play.No, "The receiver uses classical key exchange when only a classical share arrives.")
		}
	default:
		add(play.QX25519MLKEM, play.Yes, "An offer of X25519MLKEM768 alone succeeds.")
		add(play.QPQ, play.Yes, "A sender can negotiate X25519MLKEM768 after STARTTLS.")
		add(play.QPQDefault, play.Yes, "With both shares available the receiver chooses X25519MLKEM768 over X25519.")
		if b == noHybridRetry {
			add(play.QPQRetry, play.No, "When the sender lists both groups but sends only an X25519 share, the receiver takes it.")
		} else {
			add(play.QPQRetry, play.Yes, "When the sender lists both groups but sends only an X25519 share, a HelloRetryRequest asks for X25519MLKEM768.")
		}
	}
	if b == otherName {
		add(play.QCertName, play.No, "The certificate covers mx.other.test alone.")
	} else {
		add(play.QCertName, play.Yes, "The certificate covers the host name given to the sender.")
	}
	return facts
}
