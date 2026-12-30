// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

const (
	QDNSSECSigned  Question = "dns.signed"
	QDNSSECDS      Question = "dns.ds"
	QDNSSECRSASHA1 Question = "dns.rsasha1"
	QCAA           Question = "dns.caa"
	QCAAInherited  Question = "dns.caa.inherited"
	QTLSA          Question = "dns.tlsa"
	QTLSAMatch     Question = "dns.tlsa.match"
	QMTASTS        Question = "dns.mta-sts"
	QTLSRPT        Question = "dns.tls-rpt"
	QDKIM          Question = "dns.dkim"
	QDKIMShort     Question = "dns.dkim.short"
	QNullMX        Question = "dns.mx.null"
	QMXNoAddress   Question = "dns.mx.no-address"
)

func init() {
	Families = append(Families, Family{"dns", "DNS and mail policy", 700, 799})
	only := []Protocol{DNS}
	Questions = append(Questions, []QuestionInfo{
		{QCAA, "Does a CAA record apply to shop.example.test within example.test?", only},
		{QCAAInherited, "Does shop.example.test inherit its CAA record from example.test?", only},
		{QDNSSECSigned, "Is the shop.example.test zone signed?", only},
		{QDNSSECDS, "Does the parent publish a DS record for shop.example.test?", only},
		{QDNSSECRSASHA1, "Does the zone use RSA with SHA-1 for its signatures?", only},
		{QTLSA, "Does the mail host publish TLSA records for SMTP on port 25?", only},
		{QTLSAMatch, "Does a published TLSA record match the certificate shown over STARTTLS?", only},
		{QMTASTS, "Does shop.example.test publish an MTA-STS DNS record?", only},
		{QTLSRPT, "Does shop.example.test publish a TLS reporting record?", only},
		{QDKIM, "Does selector mail at shop.example.test publish a DKIM key?", only},
		{QDKIMShort, "Is the RSA key at selector mail shorter than 2048 bits?", only},
		{QNullMX, "Does shop.example.test publish a null MX?", only},
		{QMXNoAddress, "Does an MX name a mail host with neither an IPv4 nor an IPv6 address?", only},
	}...)
}
