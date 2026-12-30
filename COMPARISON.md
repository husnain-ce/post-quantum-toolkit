# How this compares with other projects

We read the pages of about 40 related projects on 30 December 2026. This page says what is different here,
what is not, and when another project is the better choice. If a line about your project is wrong, please open
an issue.

## Which tool should I use?

- **To encrypt a file for somebody, use [age](https://github.com/FiloSottile/age).** Its new keys are
  post-quantum hybrid keys by default since version 1.4.0. It streams files of any size, and there are
  versions in Go, Rust and TypeScript.
- **To encrypt and sign in a standard format, use OpenPGP with [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html).**
  [Sequoia](https://gitlab.com/sequoia-pgp/sequoia), [OpenPGP.js](https://github.com/openpgpjs/openpgpjs)
  and others support it.
- **To protect data inside a product, look at [Tink](https://developers.google.com/tink) first.**
- **To compare published results of well-known TLS and SSH scanners, use
  [PQC Readiness Lab](https://github.com/ocatak/pqc-readiness-lab).** It has scored eight tools.
- **To check your own server, use a scanner** such as [testssl.sh](https://github.com/testssl/testssl.sh),
  [SSLyze](https://github.com/nabla-c0d3/sslyze) or [ssh-audit](https://github.com/jtesta/ssh-audit).

Try `hybrid-file-crypto` if you want to study or test a small signed format with a written policy.
Try `pqplay` if you write a scanner and want many local servers with known answers.
Both are young. The file format is a draft, only the authors have reviewed this repository, and it has
run on one Mac.

## What is different here

1. **The caller brings a written policy.** It names purposes, and for each one the allowed suites, the
   oldest accepted policy version and whether a signature is required. The purpose in the file must match.
   See [section 4 and section 7](kit/SPEC.md). Parts of this exist elsewhere. The
   [AWS Encryption SDK](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/concepts.html) can
   bind a purpose to the data and limit the suites, and rage can demand post-quantum keys. We did not find
   all these rules together in one written policy in the projects we read.
2. **Four readers are compared with a [model](kit/interop/model/README.md).** For each of
   52,428 combinations of facts the test uses one example per suite with a positive size limit.
   All four readers returned the expected result. The test compares final answers.
   [Its limits](kit/interop/model/PROOF.md) explain what else could differ. We did not
   find this in the projects we read.
3. **A census of old keys and a plan.** [`hfc census` and `hfc plan`](kit/docs/census.md) total the files
   for each key and spread the re-encryption over several nights. `age-inspect` reports on a file, and
   pqfile can change the keys of a whole folder. We did not find a report by key with a schedule in the
   projects we read.
4. **TLS, SMTP, SSH and DNS in one catalogue.** [Each server](pqplay/scenarios/all.go) states its facts, and
   a [separate client](pqplay/docs/architecture.md) checks them. We did not find all four together in the
   projects we read.
5. **Pairs of servers that look the same from outside.** The hidden setting differs, so the right answer is
   "unknown", and a definite answer counts as an [overclaim](pqplay/DESIGN.md). PQC TLS Observability had
   already treated "unknown" as a correct result and a guess as an error. We did not find such pairs of
   running servers in the projects we read.

These points are **not** special to us: hybrid keys, signatures where both halves must be valid, separate
programs that read one format, shared test files, and holding back content until all of it is checked.

## Where others are ahead

- **Review.** OpenPGP.js reports two complete audits, and rPGP reports two audits and a further analysis.
  libsodium has had one too. We have had none.
- **Use.** age has been public since 2019 and is packaged for many systems. We know of no outside users of ours.
- **Standards.** RFC 9980 went through the IETF. Our format is a draft. We tested it with the four readers here.
- **Large files.** age, pqfile and PostQuantum.FileEncryption can stream. We hold the whole file in
  memory. The [format](kit/SPEC.md#9-limits) permits 4 GiB of plaintext. The libraries default to 256 MiB.
- **Privacy of recipients.** Our files [show the ID of every recipient](kit/docs/threat-model.md). The usual
  age recipient types are designed to reveal less.
- **Hardware keys and passphrases.** age has both. We have neither.
- **Real servers and real results.** The two labs at the top of the second table run nginx and OpenSSL,
  and have published scores for up to eight tools. Our servers are written in Go. We have
  [scored four programs](pqplay/docs/scores.md), one run each, and only testssl.sh and Nmap among them
  are scanners. Our [adapters](pqplay/adapters/README.md) for sslscan and ssh-audit have only read
  samples that we made up.

## File encryption

"Hybrid" means a post-quantum method together with an older one. "Not found" means that we looked in
the project's own pages and did not see it.

| Project | Release we read | Languages | Post-quantum encryption | Post-quantum signature | Written format and shared tests | Outside audit |
| --- | --- | --- | --- | --- | --- | --- |
| [age](https://github.com/FiloSottile/age), [rage](https://github.com/str4d/rage), [typage](https://github.com/FiloSottile/typage) | 1.4.0, 0.13.0, 0.4.0, all December 2026 | Go, Rust, TypeScript | Hybrid, ML-KEM-768 with X25519 | Not found | [Specification](https://c2sp.org/age) and [147 test files](https://github.com/C2SP/CCTV/tree/main/age) | Not confirmed |
| OpenPGP with RFC 9980: Sequoia, [OpenPGP.js](https://github.com/openpgpjs/openpgpjs), [go-crypto](https://github.com/ProtonMail/go-crypto), [rPGP](https://github.com/rpgp/rpgp), [Bouncy Castle](https://github.com/bcgit/bc-java) | RFC of June 2026. OpenPGP.js 6.4.0, December 2026 | Rust, JavaScript, Go, Java | Hybrid, ML-KEM with X25519 or X448 | Hybrid, ML-DSA with Ed25519 or Ed448. Both must be valid | IETF standard with examples, and a public interoperability test suite | OpenPGP.js and rPGP: yes. Others not confirmed |
| [GnuPG](https://github.com/gpg/gnupg) | 2.5.25, December 2026 | C | Hybrid, in its own format or RFC 9980 mode | Not found in `gpg` | LibrePGP, and RFC 9980 if you ask for it | Not confirmed |
| [Tink](https://developers.google.com/tink) | Go 2.9.0, October 2026 | Java, C++, Go, Python | Hybrid or ML-KEM alone, by HPKE | ML-DSA, as a separate step | [Wire format](https://developers.google.com/tink/wire-format). Shared vectors not confirmed | Not confirmed |
| [PQF](https://github.com/systemslibrarian/PostQuantum.FileFormat) | Preview, draft 0.6.0 | C#, and a reader in Rust | Hybrid | Hybrid, ML-DSA-87 with Ed25519. Both must be valid | Draft specification and shared vectors | None, it says so |
| [PostQuantum.FileEncryption](https://github.com/systemslibrarian/postquantum-file-encryption) | 1.7.1, August 2026 | C#, and Rust for the web | Hybrid, in an extra package | Hybrid, in a separate file | Frozen format and shared vectors | None, it says so |
| [pqfile](https://github.com/dangel34/PQ-File-Encryption) | 4.5.0, December 2026 | Rust, with bindings | Hybrid or ML-KEM alone | ML-DSA-65 or SLH-DSA | Byte description and stored test files | Not found |
| [pqc-seal](https://github.com/tengla/pqc-seal) | No release, December 2026 | Go, also called from Node.js and C | Hybrid or ML-KEM alone | ML-DSA | Short description in its README | None, it says so |
| **hybrid-file-crypto** | 0.1, draft format | Go, Python, TypeScript, and a reader in C | Hybrid or ML-KEM alone | Hybrid or ML-DSA alone. Both halves must be valid | [Draft specification](kit/SPEC.md) and [531 cases](kit/vectors/README.md) | **None** |

[libsodium](https://github.com/jedisct1/libsodium), [CIRCL](https://github.com/cloudflare/circl),
[liboqs](https://github.com/open-quantum-safe/liboqs) and
[noble-post-quantum](https://github.com/paulmillr/noble-post-quantum) are libraries of building blocks.
Choose one of them if you are designing a format yourself.

## Testing scanners

| Project | What it runs | Protocols | Known answers | Results for real tools |
| --- | --- | --- | --- | --- |
| [PQC Readiness Lab](https://github.com/ocatak/pqc-readiness-lab) ([paper](https://arxiv.org/abs/2612.35590)) | 17 cases in Docker, 16 of them scored, with nginx, OpenSSH and Mosquitto | TLS, SSH, MQTT | 108 properties in the paper, checked by a separate program | Eight tools |
| [PQC TLS dataset](https://github.com/securagenai/pqc-tls-benchmark-dataset) ([paper](https://arxiv.org/abs/2612.05462)) | 16 scored servers in version 2, with nginx and OpenSSL | TLS | Confirmed from recorded handshakes | Four tools in several versions |
| [PQC TLS Observability](https://github.com/hypergalois/pqc-tls-observability) ([paper](https://arxiv.org/abs/2605.02978)) | 29 recorded scenarios | TLS | Yes, and "unknown" can be the right result | Its own method and public scanners |
| [planted](https://github.com/bobeleva/planted) | Nine cases in Docker | TLS, key files, source code | Yes, checked inside each case | None published yet |
| [pqc_testbed](https://github.com/mmd93ee/pqc_scanner) | Nine profiles in one Go program | TLS, SSH, SMTP, IMAP, POP3, FTP | The expected report for each profile | Tests its own scanner |
| [badssl.com](https://github.com/chromium/badssl.com) | Public sites, also in Docker | HTTPS | Described by name | Not its purpose. It tests browsers and other clients |
| [TLS-Anvil](https://github.com/tls-attacker/TLS-Anvil), [tlsfuzzer](https://github.com/tlsfuzzer/tlsfuzzer) | Tests for TLS software | TLS | Rules from the standards | Not their purpose. They test TLS libraries |
| **pqplay** | [147 scenarios](pqplay/scenarios/all.go) in one Go program | TLS, SMTP, SSH, DNS | 1,250 facts, 26 of them "unknown". Count them with `pqplay list --json` | [Four programs](pqplay/docs/scores.md), one recorded run each |

Scanners also have test servers of their own. ssh-audit and sslscan keep expected results in their
repositories, and [Zonemaster](https://github.com/zonemaster/zonemaster) has test zones for its DNS checks.

## Date and sources

All pages were read on 30 December 2026: the repositories, release notes and papers linked above, and the
[age release notes](https://github.com/FiloSottile/age/releases/tag/v1.4.0). We did not install or run
the other projects. "We did not find" describes our reading and is not a proof that it does not exist.
