<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Which tests check each rule?

The numbers follow [the format](../SPEC.md). Each row gives one change
in a disposable copy. The named tests passed before the change and failed
afterwards. Python's inspection test needed an assertion for the time.
A row tests one consequence of a rule. It cannot establish every part
of a compound rule.

The trials kept cryptographic checks in place. They removed a successful
result, tightened a boundary or changed the reported error kind. They
show what the test observes. They do not simulate accepting an invalid
signature or releasing unchecked data.

## How to run a row

Use the test letter in each rule to find the names here. Run from
`go/`, `python/` or `typescript/` with the [required runtimes](systems.md).
In Go use `go test -count=1 -run NAME .`. For D and F use
`./internal/suites` and `./internal/envelope` respectively in place of `.`.
In Python use `PYTHONPATH=src python3 -B -m unittest tests.NAME`.
For TypeScript use `node --test --test-name-pattern 'NAME' test/FILE.test.ts`.
The TypeScript names below are patterns.

| Row | Go | Python | TypeScript file and name |
| --- | --- | --- | --- |
| K | `TestVectors/keys` | `test_vectors.Vectors.test_keys` | vectors · `key cases` |
| P | `TestVectors/policies` | `test_vectors.Vectors.test_policies` | vectors · `policy cases` |
| N | `TestNewPolicy` | `test_policy.Objects.test_fresh_ids` | policy · `a new policy has a fresh ID` |
| W | `TestSealErrorOrder` | `test_seal_errors.SealErrors.test_order` | seal-errors · `seal error order` |
| F | `TestEveryFileHasItsOwnKey` | `test_files.Freshness.test_threads_share_no_nonce_and_no_key` | races · `200 files made at once` |
| R | `TestRoundTrip/hybrid-x25519/signed=true` | `test_files.RoundTrip.test_lengths_and_recipients` | roundtrip · `round trip, hybrid-x25519, signed, recipients: 64` |
| H | `TestInspectNeedsNoKey` | `test_files.RoundTrip.test_verified_fields` | roundtrip · `round trip, hybrid-x25519, signed, recipients: 1$` |
| D | `TestVectorDerivations` | `test_vectors.Vectors.test_derivations` | vectors · `values between the steps` |
| O | `TestVectors/files` | `test_vectors.Vectors.test_open` | vectors · `open cases` |
| I | `TestInspectNeedsNoKey` | `test_rules.Inspecting.test_fields` | roundtrip · `round trip, hybrid-x25519, signed, recipients: 1$` |

For C use `make -C interop/reader-c reader` from the kit folder, then
`python3 -B interop/reader-c/vectors.py interop/reader-c/reader vectors/vectors.json`.
Its `run` test checks the same K, P, D and O cases. C has no policy generator,
writer or inspection API. It returns a digest and length on success.
For 5.5 the C comparison received an empty tag.
The names below refer to [shared cases](../vectors/README.md). W uses
[the writer cases](../vectors/seal-errors.json).

## The Rust library

The tables below name tests in Go, Python and TypeScript. For Rust a program does
the same work. From the folder `kit/rust` run

```sh
python3 -B break_rules.py
```

It makes 48 changes to a copy of the library, one at a time, and runs all tests
after each. Most of them remove a check or move a limit by one. On 31 December 2026
the tests caught 44. The other four change nothing that a caller can see, and the
program prints the reason for each.

## Keys and policies

| Rule | Test | Example | Change that the test caught |
| --- | --- | --- | --- |
| 3.1 Derive the public key from a seed | K | `s1-secret-decryption` | Refuse the result of seed import |
| 3.2.1 Use the exact suite length | K | `s1-public-encryption` | Exclude the correct length |
| 3.2.2 ML-KEM coefficients end at 3328 | K | `s1-ml-kem-coefficient-3328` | Refuse even a successful ML-KEM import |
| 3.2.3 X25519 is below the field prime | K | `s1-x25519-p-minus-1` | Exclude the largest valid value |
| 3.2.4 Accept uncompressed P-384 points on the curve | K | `s2-public-verification` | Refuse a valid point |
| 3.3 Report the public key ID | K | `s1-public-encryption` | Omit the ID |
| 3.4 Read one key, ignoring comments and blank lines | K | `text-crlf-comment` | Count the comment as another key |
| 4.1 UTF-8 text up to 65536 bytes | P | `65536-bytes` | Refuse the last allowed byte |
| 4.2 Fixed header and 1 to 256 purpose lines | P | `256-purposes` | Stop at 255 |
| 4.3 Give each policy a fresh ID | N | Two policies | Omit the random ID |
| 4.4 Unique purpose names of 1 to 63 characters | P | `purpose-63-long` | Stop at 62 |
| 4.5 Read suites include the write suite, in order without repeats | P | `all-suites` | Refuse a list of three |
| 4.6 Yes or no for signing, minimum at most the version | P | `min-version-is-version` | Exclude equality |
| 4.7 Plain decimal with no leading zero | P | `largest-version` | Exclude the largest permitted decimal |

The libraries load one policy at a time. The application must preserve its
ID and advance its version on edits. No single parse can check that history.
K also covers the other side of the boundaries, including a coefficient
of 3329, the field prime, an off-curve point and a key one byte short.
P includes `version-plus`, `min-version-leading-zero` and `read-repeated`.

## Writing and signing

| Rule | Test | Example | Change that the test caught |
| --- | --- | --- | --- |
| 5.1 Match the purpose, suites, signer and unique recipients | W | `duplicate` | Lose the duplicate's `bad-argument` |
| 5.2 Draw a fresh 32-byte file key | F | Repeated writes | Stop at the file key draw. F also unwraps the results and counts distinct keys |
| 5.3 Wrap for every recipient in rising ID order | R | 64 recipients | Omit sorting |
| 5.4 Write the header fields | H | Explicit time | Write 1 instead of the supplied time |
| 5.5 Derive the keys and the full header tag | D | `s1-file-keys` | Omit the returned tag |
| 5.6 Split into records, including one for empty input | R | Zero bytes | Omit the empty record |
| 5.7 Append a signature when required | R | Signed file | Discard the signature after signing |
| 5, error group 1. Check the call | W | `time-low` | Lose `bad-argument` for time zero |
| 5, error group 2. Look up the purpose | W | `purpose` | Lose `not-allowed` for a missing purpose |
| 5, error group 3. Check the keys | W | `missing` | Lose `bad-argument` for a missing signer |
| 5, error group 4. Bound the plaintext | W | `size` | Lose `too-large` for excess input |
| 6. Build the composite message | D | `s1-signed-message` | Omit the context length |

For the error groups the changed writer returned `failed` at the same stop.
W checks single mistakes and pairs, including a missing purpose with excess
input. D also checks the pure suite's message and each suite's unwrap.
Go's `TestRFC10073Examples` checks the composite layout with two contexts.
O includes `s2-ecdsa-high-s` and separate changes to each signature half.
No example establishes the quality of the random generator.

## Reading

| Rule | Test | Example | Change that the test caught |
| --- | --- | --- | --- |
| 7.0 No trusted signers for an unsigned purpose | O | `s1-order-signers-before-limit` | Lose `bad-argument` |
| 7.1 Apply the file limit first | O | `s1-garbage-over-the-file-limit` | Lose `too-large` |
| 7.2 Parse fields and records, then bound plaintext | O | `s1-limit-exact` | Exclude the exact limit |
| 7.3 Match the policy and clock | O | `s1-time-300-ahead` | Stop at 299 seconds |
| 7.4 Find a trusted signer and verify | O | `s1-no-trusted-signer` | Lose `not-allowed` for a missing signer |
| 7.5 Select the recipient by suite and ID | O | `s1-key-of-another-suite` | Lose `no-key` |
| 7.6 Unwrap, check the tag and open every record | O | `s1-tag-first-byte-changed` | Misreport the failure as `bad-file` |
| 7.7 Return all the plaintext only on success | O | `s1-unsigned-1` | Drop the plaintext from a success. In C drop the digest |
| 7, inspection. Return unverified fields | I | Signed header | Drop the header in Go, the time in Python or the unverified marker in TypeScript |

O checks the final answer, including errors on a damaged last record.
The absence of earlier output also depends on how the programs hold the
result. See the [limits of the model](../interop/model/PROOF.md).
Timing properties such as constant-time tag comparison require separate
review. These tests only compare results.
