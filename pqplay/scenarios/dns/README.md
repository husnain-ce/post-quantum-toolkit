# DNS and mail policy

Each scenario serves its own copy of `shop.example.test` and its parent
`example.test`. Ask that server directly. It never forwards a query.
It handles one IN question per message, with optional EDNS. A TCP
connection can carry several messages.

| Numbers | What to ask |
| --- | --- |
| 700 to 704 | Look up CAA at the child, then at the parent if needed. Stop at `example.test`. SERVFAIL leaves the answer unknown. |
| 710 to 713 | Ask for DNSKEY and SOA with the DNSSEC OK bit set. Check the signatures and ask for DS at the child name on the same server. The parent is unsigned. |
| 720 to 722 | Read MX, then ask for TLSA at `_25._tcp.mx.shop.example.test`. Compare the SHA-256 digest with the full leaf certificate from STARTTLS. These cases measure the match alone. They do not establish DNSSEC trust. |
| 730 to 733 | Read TXT at `_mta-sts.shop.example.test` and `_smtp._tls.shop.example.test`. The MTA-STS HTTPS policy file is out of scope. |
| 740 to 742 | Read TXT at `mail._domainkey.shop.example.test`. Retry a truncated UDP reply over TCP. Join the strings within one record before decoding the public key. |
| 750 to 754 | Check for a null MX before looking up both A and AAAA for a mail host. |

## In memory

Run `go test ./scenarios/dns` from the module root. Each scenario's
`New(lab)` returns a `*play.DNSHandler`. Call `h.Reply(query, false)` for
one UDP datagram. Use `play.NewMemory` and `play.ServeListener` with
`h` for framed DNS over TCP and with `h.Mail` for SMTP when present.

## Loopback lab

Given a DNS scenario `s`, a context `ctx` and a lab from `play.NewLab()`,
use the same handler for both DNS transports and the mail service.

```go
handler, err := s.New(lab)
if err != nil {
    return err
}
running, err := play.StartDNS(ctx, handler.(*play.DNSHandler), 0)
if err != nil {
    return err
}
defer running.Stop()
```

The server listens on 127.0.0.1. Use `running.Port` for UDP and TCP.
A nonzero `running.MailPort` is the local port for SMTP in place of 25.
Keep port 25 in the TLSA query. Use the MX name for TLS and trust
`lab.Pool()`. The mail service accepts no messages.
