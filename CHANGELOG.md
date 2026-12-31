<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Changes

There is no release yet. To name the version you use, write down the commit: `git rev-parse HEAD`.

## 0.1, not released

The file format is version 0, a draft. A change that breaks old files will be listed here first.

### Since 31 December 2026

- A fourth library and command, in Rust. It reads and writes the same files.
- A [measured comparison](kit/measure/README.md#next-to-other-programs) with age, rage and OpenSSL.
- `hfc id FILE` shows the ID of a key file, so that two people can compare it.
- `hfc open` says who signed a file, or that nobody did, in every language.
- `hfc serve` refuses an operation it was not started for before it reads the content.
- `pqplay --version` prints the version.
- The cryptography under each library passes 3,650 public hard cases from Project Wycheproof.
- The Go programs pass their tests on Oracle Solaris 11.4 and on OmniOS.
- New pages for [security teams](docs/security-teams.md) and for [the decision](docs/decision.md).

### First publication, 30 December 2026

- hybrid-file-crypto for Go, Python and TypeScript, with a reader in C.
- pqplay with 147 scenarios for TLS, SMTP, SSH and DNS.
