# Scanner adapters

An adapter describes a command for one local scenario and reads the result.
The caller runs the program. The tests use [sample reports](testdata/README.md)
and need neither installed scanners nor a network connection.

| Name in `ByName` | Format | Scenarios |
| --- | --- | --- |
| `testssl.sh` | 3.2.1 pretty JSON | TLS, SMTP |
| `nmap` | 7.98 XML | TLS, SSH |
| `openssl` | 4.1.1 `s_client -status` | TLS, SMTP |
| `dig` | DiG 9.10.6 text | DNS |
| `sslscan` | 2.2.5 XML, from its source | TLS, SMTP |
| `ssh-audit` | 3.3.0 to 4.0.0 JSON, from its source | SSH |
| `generic` | [Answers](../answers/answers.go) JSON | TLS, SMTP, SSH, DNS |

The table names the formats the parsers target. The OpenSSL and DiG samples
come from lab runs. We wrote the Nmap, testssl.sh and generic samples by hand.
We have tried OpenSSL, DiG, Nmap and testssl.sh on macOS. These samples do
not show that each version worked on every scenario in this catalogue.
**Nobody has compared the sslscan and ssh-audit adapters with the real
tools yet.** Both samples are made up. The following mappings, commands
and exit statuses come from reading each tool's source. Run the real tools
before publishing a comparison.

## Reading a result

`All() []Adapter` lists the formats. `ByName(name) (Adapter, bool)` looks up
an exact name. Give `Command` an `adapters.Target` and the lab CA path. The
target contains only the host, port, companion mail port, protocol and ID.
The result gives the program, expanded arguments and original template to
save. A blank program means there is no command for that target or configuration.
The built-in tools use IPv4 loopback. The host is `localhost` except in DNS
exercises, where `shop.example.test` is the name to look up.

Pass the program and arguments separately. Close standard input, keep stdout
and stderr separate and limit the two streams to `MaxOutput` (1 MiB in
total) while collecting them. Stop on overflow or timeout. Pass both streams
and the exit status to `Parse`. It checks the limit again. Never pass a
truncated report as a complete one.

An error means the run failed. A missing answer means the tool was silent
on that question. An explicit inability to test a question gives
`unknown`. A hybrid group says nothing about whether either of its parts
works alone. The built-in adapters leave browser defaults, retries and
classical-only refusal unanswered.

## sslscan

sslscan 2.2.5 writes a single XML `document` to stdout with
`--xml=-`. The one `ssltest` must identify the loopback address and port.
Use `localhost` for SNI and add `--starttls-smtp` for SMTP. An upgrade
attempt alone cannot show both advertisement and completion of STARTTLS.

| Field in `ssltest` | Question | Yes | No | Silence |
| --- | --- | --- | --- | --- |
| `protocol` with `type="tls"` and `version` 1.0, 1.1, 1.2 or 1.3 | Matching `tls.1.0` through `tls.1.3` | `enabled="1"` | `enabled="0"` | Missing row, other type, version or value |
| `cipher` with `status` accepted or preferred and `sslversion` TLSv1.0 through TLSv1.2 | `kex.static-rsa` | Exact `cipher` name for RSA key transport in [the suite list](tls.go) | Never | RSA authentication alone, missing or unrecognised suite, version or status |
| Same cipher row | `cipher.3des` | Exact 3DES suite in the same list | Never | All other rows |
| Group names, curve names and ordering | Group, preference, retry, default and requirement questions | Never | Never | Always |

A preferred cipher in one list cannot tell us which of two particular
suites the server would choose in a different offer. Conflicting version
results, including a recognised accepted suite for a disabled version,
fail the report. We leave group names out until we know which rows
require a completed handshake.

## ssh-audit

ssh-audit 3.3.0, 3.9.0 and 4.0.0 write one server report to stdout with
`-j`, and name their version in the help text (`-h`). The JSON field
`target` must be the loopback address and port, as in `127.0.0.1:20443`. Each array
below must contain objects. A null list or row fails the attempt. We read
only exact names in an object's `algorithm` string. A list can be filtered
or cover just one direction.

| Field | Question | Yes | No | Silence |
| --- | --- | --- | --- | --- |
| `key[].algorithm` | `ssh.hostkey.ssh-rsa-sha1` | `ssh-rsa` | Never | Missing or other names, including `rsa-sha2-256` |
| `key[].algorithm` | `ssh.hostkey.ssh-dss` | `ssh-dss` | Never | Missing or other names |
| `key[].algorithm` | `ssh.hostkey.ssh-ed25519` | `ssh-ed25519` | Never | Missing or other names |
| `enc[].algorithm` | `ssh.cipher.aes128-cbc` | `aes128-cbc` | Never | Missing or other names |
| `mac[].algorithm` | `ssh.mac.hmac-sha1-96` | `hmac-sha1-96` | Never | Missing or other names |
| `kex[].algorithm` | `ssh.kex.group1-sha1` | `diffie-hellman-group1-sha1` | Never | Missing or other names, including group 14 |
| Key exchange names and order | `ssh.pq.supported`, `ssh.pq.default`, other exchange questions | Never | Never | Always |

An algorithm offer can be followed by a disconnect. It cannot establish
that the exchange works or that an OpenSSH client would use it. Ignore
recommendations, notes and fingerprints. Statuses 2 and 3 mean
that a completed report has warnings or failures. Status 0 means neither.

For both tools, a missing or unfamiliar finding leaves that question out.
An unreadable report, missing target, wrong port, absent result sections
or failed command makes the whole attempt fail. Keep stderr separate.

## testssl.sh

The command requests protocol, forward secrecy, server preference and
certificate results. It writes the JSON to a file, because testssl.sh also
prints warnings to stderr. The argument `{report}` stands for a path in a
temporary folder. The runner passes the content of that file to the parser in
place of stderr. For saved reports, put just the JSON on stdout and leave
stderr empty.

`--warnings off` lets a scan go on when testssl.sh meets a problem, for
instance when its OpenSSL cannot connect but its own handshakes can. With
`batch` it would stop there. The report then starts with a warning entry,
which the parser skips.

The parser expects one target and a completed `scanTime`. The script sums
check results, so a non-zero status below its fatal range can still carry
a report. An interrupted report or a status of 242 or above fails. testssl.sh
uses 245 when it cannot tell what a server speaks and 246 when it cannot
connect, so those runs count as failures of the tool.

- `protocols` gives TLS version findings. Draft-only TLS 1.3 results do
  not establish support for the final version.
- `fs` gives named KEMs and curves. A missing name may reflect the local
  client's capabilities or an early stop.
- `serverPreferences` gives individual cipher suites. Only recognised
  suites count for RSA key transport or 3DES. A combined 3DES and IDEA
  category cannot distinguish them.
- `serverDefaults` can give the leaf signature, RSA key length, expiry
  and name check. Numbered certificates and common-name-only matches
  are left out because the individual results can differ.

## Nmap

For TLS the parser reads the version and cipher rows in
`ssl-enum-ciphers`. It records the suites the script reports as accepted.
The script can make that judgement before a handshake completes. The
parser never fills in missing versions or ciphers.

For ECDHE with RSA authentication, a named curve in `kex_info` describes
the key exchange. With ECDSA it might describe the certificate. For TLS 1.3
Nmap sends an empty key share, so the group might be a retry request.
Neither case gives a group answer here.

For SSH, `ssh2-enum-algos` reports the complete server host key offer.
The parser can therefore answer yes or no about the exact name `ssh-rsa`.
The script stops after the exchange of algorithm lists. It cannot show
which key exchanges complete or what an OpenSSH client would negotiate.

## OpenSSL

`run` calls `openssl version` once. If that program identifies itself
as LibreSSL, the command exits 1 before opening a port or writing an
answers file. Put OpenSSL first on `PATH` and retry.

One `s_client` connection gives the negotiated version, the cipher and, where
recognised, the group. It also shows

- whether an OCSP response was stapled, asked for with `-status`,
- whether the leaf signature is post-quantum, from a recognised `sigalg`
  on entry zero of the certificate chain,
- whether a certificate after the leaf has the leaf issuer's name,
- whether the leaf ends within 30 days, from its own end date,
- on a TLS 1.2 connection, whether extended master secret was used.

The parser checks for one connection marker across standard output and
takes the reported fields from the summary. Later bytes can come from the
server. It uses standard error for the verification callback and attributes
an expiry error to the leaf only at depth zero. It compares the issuer by
name without checking a signature. The handshake signature and the leaf
certificate signature are separate. The adapter leaves RSA key length
unanswered even when the summary lists it.

The adapter does not say which key exchange a server prefers. A server that
picks RSA key transport in one handshake may have had no other choice with
that client, and one connection cannot tell.

A handshake that stops part way is a failed run, even if `s_client` has
already printed a certificate. No answer is salvaged from it.

The SMTP commands request STARTTLS. Neither a service label nor a completed
TLS exchange alone shows that the server advertised the upgrade in its
EHLO reply. The adapters leave the combined `starttls` question out.

## dig

One invocation asks the scenario's server for the CAA, DNSKEY, DS, MX, TXT,
TLSA and address records of the lab's names, over UDP, and over TCP where a
reply is cut short. The names are fixed. Answers about the mail host count
only when the MX record names it.

- The parser distinguishes absence, an inconclusive reply and a missing reply.
  For example, a CAA lookup that returns SERVFAIL can give `unknown`.
  An incomplete MX reply leaves the null MX question unanswered.
  If a required reply is missing from the output, the run fails.
- The adapter joins TXT strings within each record. It checks the entire
  MTA-STS version and the policy ID. DKIM defaults to version DKIM1 and RSA.
  An empty `p` revokes a key. A missing or unreadable key field gives no answer.
- A null MX must be the sole MX and have preference zero and exchange `.`.
  An authoritative reply with no MX and a zone SOA establishes `no`.
  An incomplete set or referral gives no answer.
- A zone is called signed when it has a DNSKEY record and a signature over it.
  `dig` does not check the signature.
- RSA with SHA-1 is read from the algorithm number of the zone's key.
- Whether a TLSA record matches the certificate, and how long a DKIM key is,
  are left out. `dig` shows neither.

## Generic commands

Call `NewGeneric(argv) (Adapter, error)` with the program followed by its
arguments. The registry entry alone can parse a result. Only run a program
you trust. The adapter does not restrict what a user-supplied program does.
There is no universal version flag, so `VersionCommand` returns a blank
program for this adapter.

Arguments can contain `{host}`, `{port}`, `{mailport}`, `{ca}`, `{scenario}`
and `{protocol}`. The mail port is 0 unless DNS has a companion SMTP server.
Each token expands once. The program name stays literal. The report keeps
the original template. For example, an argument list in Go could be

```go
[]string{"./example-client", "{host}:{port}", "--ca", "{ca}", "--id", "{scenario}"}
```

Print a file with one successful run on stdout, or the run object alone.
Use the exact scenario ID from the invocation. The [test fixture](testdata/generic.json)
uses an invented ID. For a file you can score, see the
[worked example](../docs/answers-format.md#a-file-for-scoring).
Use only questions for its protocol. A tool can return an empty answers
object if it has nothing to say. Diagnostics belong on stderr. The two
streams together must fit within 1 MiB per invocation. A saved
[answers file](../docs/answers-format.md) may hold 1 to 3,000 runs
and must fit within 4 MiB including whitespace.

```json
{"scenario":"config-hybrid","answers":{"tls.1.3":"yes","pq.supported":"unknown"}}
```
