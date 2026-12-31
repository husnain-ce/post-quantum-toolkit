<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Opening a file, one decision at a time

Draft format. Reviewed by its authors only, not by an outside cryptographer.

In this directory, `make model` uses only Python 3.12 and its standard
library. It checks all 52,428 rows of the [section 7](../../SPEC.md#7-reading-a-file)
model for error order, signature requirements and the source of returned
data. Success requires every check to pass. Worsening a fact cannot turn
refusal into success. Secret failures must share one error kind.

`make check` also builds 25 files per suite and checks every row in Go,
Python, TypeScript, Rust and C. That gives 786,420 comparisons with positive
limits. Success includes the length, plaintext digest and all returned
header fields. C reports only length and digest. See the [proof, assumptions
and cover](PROOF.md). The check assumes correct cryptographic operations
and stable inputs. A final error cannot tell us whether a reader exposed
any data earlier. A witness for one row cannot cover every input in it.

Use the kit's existing Python environment with cryptography 49 or later,
Go 1.27.5, Node 24.11.1, Rust 1.89 or later, a C11 compiler and OpenSSL 3.5
or later. Override `PYTHON`, `GO`, `NODE`, `CARGO`, `CC` or `OPENSSL` as needed.
No install or network. The Rust packages must be in cargo's cache.
`make static` adds Ruff, the local TypeScript compiler and Go checks.

**Explicit zero limit.** [One byte of content](zero.json) opens in Go
with its default limit. The other readers return `too-large`. The check
enforces these API conventions separately as specified in section 9.

[Architecture](../../docs/architecture.md) · [Apache-2.0](../../LICENSE-APACHE) or [MIT](../../LICENSE-MIT)

Made by Husnain (github.com/husnain-ce) and Claude, the AI model by Anthropic.
