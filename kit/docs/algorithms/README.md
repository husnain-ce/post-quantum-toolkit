<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# How a sealed file works

**Version 0 is a draft. Only its authors have reviewed it.**

Send the same archive to two people and you encrypt the content once. Each gets a different way to recover the same fresh 32-byte file key, `F`.
How can each reader tell that the recipient list, the archive and the very last byte belong together?

## What does each algorithm contribute?

A [suite](../../SPEC.md#2-suites) fixes the algorithms. A key encapsulation mechanism (KEM) gives the writer a shared secret and some public bytes called `enc`. The reader uses a private key and `enc` to recover that secret. Hybrid Public Key Encryption (HPKE) uses the secret to encrypt and authenticate `F`. We call this wrapping.

| Algorithm | Job here | What we rely on |
| --- | --- | --- |
| X25519 | Classical agreement in suite 1 | Elliptic curve Diffie-Hellman. Computing the shared secret from the public values should be hard. |
| P-384 | Curve for agreement and signing with separate keys in suite 2 | Diffie-Hellman for agreement. Recovering the secret multiplier from a public point is the discrete logarithm problem. |
| ML-KEM | Supplies a secret in every suite | Module Learning With Errors (Module-LWE). Linear equations with small errors added should be hard to distinguish from random data. |
| HPKE | Wraps `F` for one recipient | A KEM secret that looks random, HKDF and authenticated encryption. Base mode gives no sender identity. |
| HKDF | Derives keys for separate jobs | HMAC can extract a secret and produce outputs that look independent under distinct labels. |
| HMAC | Authenticates the header | Without the key, a valid tag on a changed header should be hard to produce. |
| AES-256-GCM | Protects `F` and, under a separate key, the records | AES behaves like a random permutation without the key. GCM needs distinct nonces per key and limits on use. |
| SHA-512 | Hashes the body for signing | Collision resistance. Finding two bodies with the same digest should be hard. |
| Ed25519 | Classical signature in suite 1 | Elliptic curve discrete logarithms, the signature construction and its hash. |
| ECDSA | Classical signature in suite 2 | The corresponding assumptions on P-384 and correct per-signature randomness. |
| ML-DSA | Signs in every suite | Module lattice problems including Module-LWE and variants of the short integer solution problem (Module-SIS). |

A lattice is a grid of points made by adding integer multiples of vectors. Here the arithmetic groups numbers into blocks.
A short relation uses small coefficients, at least one nonzero, to give zero in that arithmetic.

## Why combine two exchanges?

Curve and lattice schemes rely on different problems. The combiner should
keep its output indistinguishable from random if either secret stays protected,
even given the public exchange and the other secret. Two separate wraps would
let either component reveal `F`. The writer wraps it **once per recipient**.

Suite 1 pairs ML-KEM-768 with X25519 (X-Wing). Suite 2 pairs ML-KEM-1024
with P-384. In both, [SHA3-256](../../SPEC.md#appendix-a-hpke-where-a-runtime-lacks-it)
takes the ML-KEM secret, curve secret, temporary curve public key, recipient
curve public key and a fixed label, in order. The ML-KEM ciphertext travels
in `enc` outside that hash's explicit inputs. Suite 3 uses ML-KEM-1024 directly.

## Why does AES use 256 bits?

A uniformly chosen 256-bit key has 2²⁵⁶ possibilities. In an ideal model, Grover's generic quantum search takes about the square root, 2¹²⁸ queries.
Each iteration needs the state left by the previous one. That long sequence requires sustained quantum computation. Splitting the search across machines costs extra total work. The query count alone gives no running time in years.

AES keys go up to 256 bits. A longer independent key for another cipher
could raise the generic search cost. Expanding the same 32 random bytes of
`F` into more bytes adds no randomness. It would leave the GCM tag length,
public key assumptions and consequences of a stolen key unchanged.

## Why does the content key depend on the header tag?

The header `H` includes the purpose, policy ID and version, time, signing
fields and **every** recipient entry. HKDF derives a header key from `F`.
HMAC over `H` gives the public tag `M`. A second HKDF call takes `F` and
includes `M` in its label to derive the content key, called the payload key.

Imagine editing the recipient list while keeping `F`. The changed tag should
lead to a different payload key, so the old records fail their checks under
the edited header. Successful readers should agree on the content. This
relies on the tag binding the file key and header together, a separate
assumption from resistance to forgery. One reader cannot tell if another
recipient's entry works.

## Why cut the content into records and mark the last one?

Each GCM call handles at most 65,536 plaintext bytes. Each record costs 12 bytes for a random nonce (a value for one use) and 16 for the tag.
This bounds the work per call. The reader still holds back the entire result. The cap of 65,536 records limits nonce reuse risk and gives a 4 GiB plaintext ceiling.

For 65,537 bytes, the first piece is full and the last holds one byte. GCM also checks nine bytes of associated data constructed locally.
The first eight give the index in big-endian order. Reordering records changes their expected indices. The last byte says whether this is the end.
Cut off the second record and the first would need a final flag of 1 where its tag expects 0. Even an empty file has one authenticated final record. An exact multiple needs no extra record.

## What does a composite signature cover?

The body `B` is `H`, then `M`, then all records including nonces and tags.
[Section 6](../../SPEC.md#6-signature) defines the message `T`. For suites 1
and 2, join `CompositeAlgorithmSignatures2025`, the suite's signature label,
one byte giving the context length, the context `hybrid-file-crypto/v0 file`
and SHA-512 of `B`. Both halves must verify against the same `T`.

ML-DSA uses the label as its context. Ed25519 signs `T` directly. ECDSA
uses SHA-384 of `T`. The file stores fixed-width `r` and `s`, with `s` in the lower half of its range. Suite 3 signs
`hybrid-file-crypto/v0 pure-1024` followed by the body digest with ML-DSA-87
alone, using the file context above.

The signature binds the recipients, purpose, policy fields, time and encrypted
content. It cannot establish that the time was true or this is the latest copy.
Anyone with the public encryption key can write an unsigned file.

## What can a future quantum computer learn from a copy stored today?

The size, purpose, time, policy ID and version, recipient IDs and any signer
ID are visible today. IDs link files. Now assume a machine can solve the
curve discrete logarithms, while the lattice schemes, combiners, hashes and
symmetric protection still hold. Under those [assumptions](../threat-model.md)
the contents stay private in all three suites.

| Suite | What still protects F | What still has to verify for changed signed content |
| --- | --- | --- |
| 1 `hybrid-x25519` | ML-KEM-768 even if X25519 fails | ML-DSA-65 even if Ed25519 fails |
| 2 `hybrid-p384` | ML-KEM-1024 even if P-384 agreement fails | ML-DSA-87 even if ECDSA fails |
| 3 `pure-1024` | ML-KEM-1024 alone | ML-DSA-87 alone |

In suites 1 and 2 the machine could supply the classical signature half. The reader still checks both. Suite 3 has no classical fallback if a lattice scheme fails.
In every suite a stolen recipient key exposes earlier intact files correctly encrypted for that key. Re-encryption cannot recall copies. Applications must handle replay.

## Where does each field start in a real file?

From the repository root with Go 1.27, run `go -C kit/examples/walkthrough run .`.
The [walkthrough](../../examples/walkthrough/main.go) takes no arguments.
It accepts only the [published test keys](../../vectors/README.md) and prints neither keys nor plaintext.
The kit checks the whole file first. The [replay](../../examples/walkthrough/trace.go) relies on that layout and uses the same Go cryptography.
Run `go -C kit/examples/walkthrough test -count=1 .` to compare the output with this page.
Offsets count bytes from zero. The tree groups the rows below.

```mermaid
flowchart LR
  F["File at 0"] --> B["Body B at 0"]
  F --> S["Signature S at 66923"]
  B --> H["Header H at 0"]
  B --> M["Header tag M at 1298"]
  B --> R["Records at 1330"]
  H --> P["Magic through count at 0"]
  H --> E["Recipient entry at 98"]
  E --> I["Recipient ID at 98"]
  E --> K["enc at 130"]
  E --> W["Wrapped key at 1250"]
  R --> A["Record 0 at 1330"]
  R --> Z["Record 1 at 66894"]
  S --> Q["ML-DSA-65 at 66923"]
  S --> D["Ed25519 at 70232"]
```

Case `s1-signed-65537` has 70296 bytes. `hfc.Inspect` reports unverified fields.
`hfc.Open` accepts the test policy, purpose `signed.1`, signer and recipient.

| Field | Offset | Bytes | Source or use |
| --- | ---: | ---: | --- |
| Magic | 0 | 3 | HFC |
| Version | 3 | 1 | Format 0 |
| Suite | 4 | 2 | hybrid-x25519 |
| Policy ID | 6 | 32 | Matches the test policy |
| Policy version | 38 | 8 | 7 |
| Time | 46 | 8 | 1800000000 UTC seconds since 1970 |
| Purpose length | 54 | 1 | 8 |
| Purpose | 55 | 8 | signed.1 |
| Signed | 63 | 1 | Signature required |
| Signer ID | 64 | 32 | Selects the trusted verification key |
| Recipient count | 96 | 2 | 1 |
| Recipient ID | 98 | 32 | Matches the decryption key's public half |
| ML-KEM ciphertext | 130 | 1088 | First part of enc |
| X25519 public key | 1218 | 32 | Rest of enc |
| Wrapped key | 1250 | 48 | Encrypted file key and GCM tag |
| Header tag M | 1298 | 32 | HMAC over H |
| Nonce 0 | 1330 | 12 | Random GCM input |
| Ciphertext 0 | 1342 | 65536 | Encrypted piece |
| GCM tag 0 | 66878 | 16 | Checks index 0, last 0 |
| Nonce 1 | 66894 | 12 | Random GCM input |
| Ciphertext 1 | 66906 | 1 | Encrypted piece |
| GCM tag 1 | 66907 | 16 | Checks index 1, last 1 |
| ML-DSA-65 | 66923 | 3309 | First signature on T |
| Ed25519 | 70232 | 64 | Second signature on T |

1. SHA-512 covers the first 66923 bytes (B). Both signatures verify the labelled message T.
2. HPKE uses enc to unwrap F. Its 65 bytes of info bind the version, role, suite and recipient ID.
3. HKDF derives the header key from F. HMAC over all 1298 header bytes matches M.
4. HKDF uses F and M for the payload key. AES-256-GCM opens each record with its nonce, index and last flag.

The replay matches all 65537 bytes from `Open` and the published SHA-256 digest.

## Where do the keys come from?

Arrows point from inputs to results. [Section 5](../../SPEC.md#5-writing-a-file) gives the bytes. Here `||` joins them.

```mermaid
flowchart TD
  RS["Random recipient seed"] --> PK["Recipient public key"]
  PK --> X["KEM with fresh randomness"]
  PK --> ID["Recipient ID"]
  X --> E["enc"]
  X --> SS["Shared secret"]
  SS & ID --> WK["HPKE key and nonce"]
  F["Random file key F"] --> W["Wrapped key"]
  WK --> W
  SK["Random signing seeds"] --> VK["Verification key"]
  VK --> SI["Signer ID"]
  ID & E & W & SI --> H["Header H with public fields"]
  F --> HK["HKDF header key"]
  HK & H --> M["HMAC tag M"]
  F & M --> K["HKDF payload key"]
  K --> R["GCM records"]
  I["Pieces, random nonces, positions"] --> R
  H & M & R --> B["Body B"]
  B --> T["Message T via SHA-512"]
  T & SK --> S["Optional signature with signing randomness"]
```

- [Random seeds](../../SPEC.md#31-from-seed-to-key) give recipient and optional signing key pairs. SHA-256 hashes the version, role, suite and public key to form each ID.
- Per recipient, the public key and fresh randomness yield `enc` and a secret. HPKE derives a key and nonce from that secret and recipient info to wrap `F`. Entries sorted by ID join the public fields in `H`.
- With `V = hybrid-file-crypto/v0`, HKDF uses `F`, empty salt and `V || " header"` for the header key. HMAC gives `M`. Repeat HKDF with `V || " payload" || M`. Both keys have 32 bytes. HPKE's HKDF, file HKDF and HMAC use SHA-256 in suite 1 and SHA-384 in suites 2 and 3. The full tag is 32 or 48 bytes respectively.
- The payload key, pieces, nonces and positions give the records. Join them after `H` and `M` to get `B`. If signed, the writer uses the signing keys and library randomness to sign `T` derived from `B`.

## When may the reader release plaintext?

In [Open](../../go/internal/envelope/envelope.go) the first failing check decides the error. Every refusal returns no plaintext.

```mermaid
stateDiagram-v2
  [*] --> Checks
  state Checks {
    [*] --> Arguments
    Arguments --> FileSize
    FileSize --> Structure
    Structure --> Policy
    Policy --> Signature: signed
    Policy --> Recipient: unsigned
    Signature --> Recipient
    Recipient --> Unwrap
    Unwrap --> HeaderTag
    HeaderTag --> Record
    Record --> Record: more
    Record --> [*]: last passed
  }
  Checks --> Refuse: first error
  Checks --> Release: all passed
  Refuse --> [*]
  Release --> [*]
```

| [Section 7](../../SPEC.md#7-reading-a-file) | Check with otherwise valid arguments | Refusal |
| --- | --- | --- |
| 0 | No trusted signers supplied for a known unsigned purpose | `bad-argument` |
| 1 | Input fits the [file limit](../../SPEC.md#9-limits) | `too-large` |
| 2 | Magic, version, suite, ranges, purpose, signing fields, 1 to 64 strictly ordered recipient IDs, record boundaries and signature space. Then check inferred plaintext size. | `bad-file`, then `too-large` for excess plaintext |
| 3 | Expected purpose, policy ID, readable suite, version in range, time at most 300 seconds ahead, matching signing rule | `not-allowed` |
| 4 | If signed, find a trusted key by suite and signer ID. Verify the signature. | `not-allowed` for missing trust, `failed` for verification |
| 5 | Find the decryption key's suite and recipient ID | `no-key` |
| 6 | Check the selected entry's curve key where applicable. Unwrap, derive keys, compare M in constant time and open every record. | `failed` |
| 7 | Return plaintext and header together | Success |

`Inspect` does step 2 alone at the format limit. The application supplies the
expected purpose independently. It must never copy that choice from the file.

## Which modules depend on each other?

Arrows show [permitted Go imports](../../go/imports_test.go). The [architecture](../architecture.md) keeps the dependencies acyclic.

```mermaid
flowchart TD
  CLI["cmd/hfc"] --> service & api & planner & census
  service --> api
  planner --> census
  api --> envelope & keys & policy & suites & rules
  envelope --> keys & policy & format & suites & rules
  census --> format & suites
  keys & policy --> suites
  keys & policy & format & suites --> rules
  suites --> crypto["Go cryptography"]
```

The command uses the service, API, planner and census. The service uses the API. The planner uses census, which uses format and suites.
The API uses envelope, keys, policy and suites. Envelope uses keys, policy, suites and format. Keys and policy use suites.
All six core modules can use the shared rules. Only suites calls cryptography. Format can split a file without a key.

## What does the re-encryption planner optimise?

`hfc plan` schedules whole files under a nightly byte budget. `exposure` uses a 0/1 knapsack for each night, sometimes with rounded costs. `nights` uses first fit decreasing and limited backtracking. In the [six-file example](../census.md#six-files-two-goals) the highest scoring first night leads to four nights total. Packing needs three. [Follow both searches](planner.md) for the recurrence, costs and limits.

## What do sealing and opening cost?

For Go with loaded keys, let `n` count plaintext bytes, `r` recipients,
`p` policy purposes and `t` trusted keys. Treat suite parameters as fixed.
[Seal](../../go/internal/envelope/seal.go) sorts IDs, wraps once per recipient
and allocates the result once. Expected time is O(p + r log(r + 1) + n)
and space including output is O(n + r). Open scans the trust list and
recipients, unwraps once and checks all records. Its time is O(p + t + r + n)
and space O(n + r + t). Signing adds a pass over the body.

The [saved measurements](../../measure/results.json) used one Apple M4 Pro with Go 1.27.5 and suite 1.
Times are medians of nine calls in milliseconds, excluding key generation. Open followed Seal.

| Plaintext | Recipients | Signed | Seal (ms) | Open (ms) |
| --- | ---: | --- | ---: | ---: |
| 1 KiB | 1 | No | 0.12 | 0.13 |
| 1 KiB | 64 | No | 5.97 | 0.17 |
| 64 MiB | 1 | No | 13.49 | 13.09 |
| 64 MiB | 1 | Yes | 57.63 | 55.10 |

For the unsigned 64 MiB case with one recipient, peak resident memory
rounded to 135 MiB for each operation. These are medians of five separate
processes including runtime and input. See the [method and limits](../../measure/README.md).

## What is proved and what do we assume?

- **Checked examples.** The Go tests use [RFC 5869, appendix A](../../go/internal/suites/suites_test.go) for HKDF and [RFC 10073, appendix D](../../go/internal/suites/rfc10073_test.go) for the composite message construction of section 2.2, with a different label. These examples check particular inputs. They give no proof of security for the file format.
- **Conditional proof.** The [reader model](../../interop/model/PROOF.md) checks the first refusal and success conditions over its enumerated facts. It assumes correct cryptographic results. It cannot prove what a running library does before returning.
- **Assumptions and choices.** We rely on the primitives, their composition, trusted key distribution, policy, clock and randomness. The suite choices, header binding, record limits and release rule belong to this draft. The [open review questions](../reviewers.md) include the combiner and header binding.
