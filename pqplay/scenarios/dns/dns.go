// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package dns serves independent versions of shop.example.test and its parent.
package dns

import "github.com/husnain-ce/post-quantum-toolkit/pqplay/play"

type setup func(*zone, *play.Lab) (play.Handler, error)

func scenario(number int, id, title, lesson string, configure setup, facts ...play.Fact) play.Scenario {
	return play.Scenario{
		Number: number, ID: "dns-" + id, Family: "dns", Protocol: play.DNS,
		Title: title, Teaches: lesson, Facts: facts,
		New: func(lab *play.Lab) (play.Handler, error) {
			z := basicZone()
			var mail play.Handler
			if configure != nil {
				var err error
				mail, err = configure(z, lab)
				if err != nil {
					return nil, err
				}
			}
			return &play.DNSHandler{Reply: z.reply, Mail: mail}, nil
		},
	}
}

func fact(q play.Question, a play.Answer, why string) play.Fact {
	return play.Fact{Question: q, Answer: a, Why: why}
}

func issue(owner string, fail bool) setup {
	return func(z *zone, _ *play.Lab) (play.Handler, error) {
		if owner != "" {
			z.add(owner, caa, []byte("\x00\x05issueca.example.test"))
		}
		z.failed = fail
		return nil, nil
	}
}

func failure(number int, id, twin, title, lesson, owner string) play.Scenario {
	s := scenario(number, id, title, lesson, issue(owner, true),
		fact(play.QCAA, play.Unknown, "Every query in the zone returns SERVFAIL, just as on "+twin+"."))
	s.Twin = twin
	return s
}

// All returns the DNS scenarios in number order.
func All() []play.Scenario {
	return []play.Scenario{
		scenario(700, "caa-direct", "CAA at the requested name", "A CAA record at the child ends the search for an issuer policy.", issue(domain, false),
			fact(play.QCAA, play.Yes, "The child names ca.example.test as an issuer."),
			fact(play.QCAAInherited, play.No, "The child has its own CAA record.")),
		scenario(701, "caa-parent", "CAA at the parent", "An empty answer at the child can still leave the parent in control of certificate issuance.", issue(parent, false),
			fact(play.QCAA, play.Yes, "The parent names ca.example.test as an issuer."),
			fact(play.QCAAInherited, play.Yes, "Only example.test publishes CAA.")),
		scenario(702, "caa-absent", "No CAA in either zone", "Check both names before reporting a missing issuer policy.", nil,
			fact(play.QCAA, play.No, "Neither shop.example.test nor example.test has a CAA record."),
			fact(play.QCAAInherited, play.No, "The parent has no CAA record to inherit.")),
		failure(703, "failure-one", "dns-failure-two", "CAA lookup fails", "A server error can hide an issuer policy.", domain),
		failure(704, "failure-two", "dns-failure-one", "CAA lookup also fails", "Repeating the same failed lookup cannot establish that CAA is absent.", ""),
		scenario(710, "unsigned", "Unsigned zone", "A working name server can serve ordinary records without any signatures.", nil,
			fact(play.QDNSSECSigned, play.No, "The child has no DNSKEY or signatures."),
			fact(play.QDNSSECDS, play.No, "The parent has no DS record for this child.")),
		scenario(711, "signed", "Signed zone with a DS record", "A matching DS links the child key to the parent. Trust in the parent is a separate question.", signed(edDSA, true),
			fact(play.QDNSSECSigned, play.Yes, "The Ed25519 key verifies the child records."),
			fact(play.QDNSSECDS, play.Yes, "The parent publishes a SHA-256 digest of the child key."),
			fact(play.QDNSSECRSASHA1, play.No, "The zone signs with Ed25519.")),
		scenario(712, "signed-no-ds", "Signed zone without a DS record", "A signature alone cannot establish a link to the parent.", signed(edDSA, false),
			fact(play.QDNSSECSigned, play.Yes, "The Ed25519 key verifies the child records."),
			fact(play.QDNSSECDS, play.No, "A DS query returns only the parent SOA in the authority section."),
			fact(play.QDNSSECRSASHA1, play.No, "The zone signs with Ed25519.")),
		scenario(713, "signed-sha1", "Legacy DNS signatures", "A matching DS can point to a key that signs with an obsolete algorithm.", signed(rsaSHA1, true),
			fact(play.QDNSSECSigned, play.Yes, "The RSA key verifies the child records."),
			fact(play.QDNSSECDS, play.Yes, "The parent publishes a SHA-256 digest of the child key."),
			fact(play.QDNSSECRSASHA1, play.Yes, "The signatures use algorithm 5, RSA with SHA-1.")),
		scenario(720, "tlsa-match", "TLSA matches the mail certificate", "Compare the digest with the certificate the mail host actually sends.", withTLSA("match"),
			fact(play.QTLSA, play.Yes, "The mail host publishes a TLSA record for port 25."),
			fact(play.QTLSAMatch, play.Yes, "The digest matches the leaf certificate shown over STARTTLS.")),
		scenario(721, "tlsa-stale", "TLSA names a different certificate", "Renewing a certificate can leave a stale digest in DNS even when the key stays the same.", withTLSA("stale"),
			fact(play.QTLSA, play.Yes, "The mail host publishes a TLSA record for port 25."),
			fact(play.QTLSAMatch, play.No, "The published digest belongs to a different leaf certificate.")),
		scenario(722, "tlsa-absent", "Mail host without TLSA", "A working STARTTLS service need not publish a certificate association.", withTLSA("absent"),
			fact(play.QTLSA, play.No, "The mail host has no TLSA record for port 25.")),
		scenario(730, "policy-both", "Both mail policy records", "Join the strings in each TXT record before reading its version. The MTA-STS HTTPS policy file is outside this test.", policies(true, true),
			fact(play.QMTASTS, play.Yes, "The MTA-STS record gives a policy identifier."),
			fact(play.QTLSRPT, play.Yes, "The reporting record gives a mailbox for TLS reports.")),
		scenario(731, "policy-absent", "No mail policy records", "Unrelated TXT records at the right names do not announce mail policies.", policies(false, false),
			fact(play.QMTASTS, play.No, "No TXT record starts with the MTA-STS version."),
			fact(play.QTLSRPT, play.No, "No TXT record starts with the TLS reporting version.")),
		scenario(732, "policy-sts", "MTA-STS through an alias", "Follow the CNAME to find the policy identifier. DNS alone cannot establish that the HTTPS policy is available.", policies(true, false),
			fact(play.QMTASTS, play.Yes, "The CNAME target publishes an MTA-STS record."),
			fact(play.QTLSRPT, play.No, "There is no TLS reporting record.")),
		scenario(733, "policy-reports", "TLS reporting alone", "A request for reports does not establish that the domain publishes an MTA-STS policy.", policies(false, true),
			fact(play.QMTASTS, play.No, "There is no MTA-STS record."),
			fact(play.QTLSRPT, play.Yes, "The reporting record names a mailbox.")),
		scenario(740, "dkim-short", "Short DKIM key", "Count the bits in the RSA modulus. The length of the DNS text is a poor guide.", dkim(1024),
			fact(play.QDKIM, play.Yes, "Selector mail publishes an RSA key."),
			fact(play.QDKIMShort, play.Yes, "The RSA modulus has 1024 bits.")),
		scenario(741, "dkim-tcp", "DKIM over TCP", "A truncated UDP reply requires another query over TCP. Join the TXT strings before decoding the key.", dkim(2048),
			fact(play.QDKIM, play.Yes, "A TCP query for selector mail returns the key."),
			fact(play.QDKIMShort, play.No, "The RSA modulus has exactly 2048 bits.")),
		scenario(742, "dkim-absent", "No DKIM key at selector mail", "A key at another selector says nothing about the requested selector.", dkim(0),
			fact(play.QDKIM, play.No, "Only selector other publishes a key.")),
		scenario(750, "mx-null", "Domain declines mail", "A single MX with preference zero and the root as its target explicitly declines mail.", mxRecord("null"),
			fact(play.QNullMX, play.Yes, "The only MX has preference zero and points to the root.")),
		scenario(751, "mx-no-address", "Mail host without an address", "The host exists, but mail cannot reach it through either address family.", mxRecord("empty"),
			fact(play.QNullMX, play.No, "The MX names a mail host."),
			fact(play.QMXNoAddress, play.Yes, "The host has a TXT record but no A or AAAA record.")),
		scenario(752, "mx-ipv6", "Mail host with IPv6 only", "An empty IPv4 answer does not rule out an IPv6 address.", mxRecord("ipv6"),
			fact(play.QNullMX, play.No, "The MX names a mail host."),
			fact(play.QMXNoAddress, play.No, "The host has an AAAA record.")),
		scenario(753, "mx-ipv4", "Mail host with IPv4 only", "An empty IPv6 answer does not rule out an IPv4 address.", mxRecord("ipv4"),
			fact(play.QNullMX, play.No, "The MX names a mail host."),
			fact(play.QMXNoAddress, play.No, "The host has an A record.")),
		scenario(754, "mx-missing", "MX points to a missing host", "A missing name and a name without address records give different replies. Neither supplies a delivery address.", mxRecord("missing"),
			fact(play.QNullMX, play.No, "The MX names a mail host."),
			fact(play.QMXNoAddress, play.Yes, "Both address queries return NXDOMAIN.")),
	}
}
