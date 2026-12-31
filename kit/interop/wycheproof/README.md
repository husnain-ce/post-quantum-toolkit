<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Hard cases from Project Wycheproof

Our own [test vectors](../../vectors/README.md) check the file format. They say little about
the cryptography underneath, which comes from Go, OpenSSL, Node and Rust crates. This check asks that
cryptography about 3,650 questions from [Project Wycheproof](https://github.com/C2SP/wycheproof), a
public collection of cases that have broken real libraries: keys with numbers out of range, damaged
signatures, points that are not on the curve, ciphertexts of the wrong length.

From the folder `kit`:

```sh
make wycheproof PYTHON=python3.12
```

Go downloads the collection once, as a module whose version and hash are fixed in
[go.mod](go/go.mod) and [go.sum](go/go.sum). We do not copy it into this repository. To use a
copy you have, set `WYCHEPROOF` to its folder `testvectors_v1`.

## Result on 31 December 2026

| | Cases | Wrong answers | Not asked |
| --- | ---: | ---: | ---: |
| Go 1.27.5 | 3,655 | 0 | 0 |
| Python 3.12.11, `cryptography` 49.0.0 | 3,611 | 0 | 44 |
| TypeScript, Node 24.11.1 | 3,655 | 0 | 0 |
| Rust 1.97.1, the crates in [Cargo.lock](../../rust/Cargo.lock) | 3,655 | 0 | 0 |

The 44 cases use HPKE with associated data. The Python package has no call for that, and the file
format does not use it.

| Area | Cases |
| --- | ---: |
| ML-KEM-768, ML-KEM-1024: keys from seeds, checks on public keys, decapsulation | 1,137 |
| HPKE with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM | 45 |
| ML-DSA-65, ML-DSA-87: verification with contexts, keys from seeds | 525 |
| X25519 and ECDH with P-384 | 1,308 |
| Ed25519 and ECDSA with P-384 | 490 |
| HKDF and AES-256-GCM | 150 |

## Where the format is stricter

The collection accepts some input that [the specification](../../SPEC.md) refuses. For these, only a
refusal counts as right:

- an ECDSA signature with the larger of its two possible `s` values (section 6);
- a compressed P-384 point (section 3.2);
- an X25519 key that is not the shortest spelling of its number (section 3.2);
- an all-zero X25519 secret (section 3.2).

The Python and TypeScript programs call the modules of the library where one exists, so these rules are
tested here too. The programs for Go and Rust call the packages directly. The rules that those two
libraries add around them are covered by the shared test vectors.

## What this does not show

- X-Wing and ML-KEM with P-384, the two hybrid key exchanges, have no cases in the collection.
  Three examples for HPKE from Go's test data are in the
  [TypeScript tests](../../typescript/test/suites.test.ts), and the
  [exchange test](../exchange.py) compares the libraries with each other.
- Signing uses fresh randomness, so a signature cannot be compared with a fixed one. The files that
  one library signs are verified by the others.
- The collection calls 29 Ed25519 cases "acceptable". Either answer counts as right there.
- Timing is not tested.
