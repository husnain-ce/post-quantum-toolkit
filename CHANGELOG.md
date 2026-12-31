<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Changes

The [releases page](https://github.com/husnain-ce/post-quantum-toolkit/releases) has the programs.

## 0.1.0, 31 December 2026

The first release.

The file format is version 0, a draft. A change that breaks old files will be listed here first.

### Changed: the licence

- The project is now under the AGPL, version 3, with a [paid licence](LICENSING.md) for closed products.
  Copies up to commit `7ceedae` keep the Apache 2.0 or MIT licence that they came with.

### Added on 31 December 2026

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
