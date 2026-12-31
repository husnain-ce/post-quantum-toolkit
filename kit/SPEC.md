# The file format, version 0

This page defines the bytes. Four libraries, in Go, Python, TypeScript and
Rust, are written from it and must agree on every rule. If a library and this page
differ, one of them has a bug: please report it.

**Status.** Version 0 is a draft. No cryptographer from outside the project
has reviewed it. A later version may change the bytes, and it will then carry
a different version number.

## 1. Conventions

1. The fields `u8`, `u16` and `u64` are unsigned and big-endian.
   Key encodings follow section 3.2.
2. `||` joins bytes. Text in `"quotes"` is ASCII with no ending zero.
3. `V` is the text `"hybrid-file-crypto/v0"`.
4. The format version byte is zero. Policy versions (including `min-version`)
   and times range from 1 through 2^53 - 1, exactly representable in
   JavaScript. Times count UTC seconds since 1970. The time a caller gives as
   the clock, for writing or for reading, ranges from 1 through 253402300799,
   the last second of the year 9999. A larger number is most often
   milliseconds, and it is a `bad-argument`.
5. A reader applies the checks for its operation, without repairing input
   or trying another suite. Section 7 distinguishes opening from inspection.

## 2. Suites

A suite fixes every algorithm. There are three, and nothing in a file, a key
or a policy can add another or change a part of one.

| | 1 `hybrid-x25519` | 2 `hybrid-p384` | 3 `pure-1024` |
| --- | --- | --- | --- |
| Key exchange | ML-KEM-768 with X25519 (X-Wing) | ML-KEM-1024 with P-384 | ML-KEM-1024 |
| HPKE KEM number | 0x647a | 0x0051 | 0x0042 |
| HPKE KDF number | 0x0001, HKDF-SHA256 | 0x0002, HKDF-SHA384 | 0x0002, HKDF-SHA384 |
| HPKE AEAD number | 0x0002, AES-256-GCM | 0x0002, AES-256-GCM | 0x0002, AES-256-GCM |
| Hash for file keys and header tag | SHA-256 | SHA-384 | SHA-384 |
| Header tag length | 32 | 48 | 48 |
| Decryption seed | 32 | 32 | 64 |
| Encryption key | 1216 | 1665 | 1568 |
| Encapsulation `enc` | 1120 | 1665 | 1568 |
| Signature | ML-DSA-65 with Ed25519 | ML-DSA-87 with ECDSA P-384 | ML-DSA-87 |
| Signing seed | 32 + 32 | 32 + 48 | 32 |
| Verification key | 1952 + 32 | 2592 + 97 | 2592 |
| Signature in the file | 3309 + 64 | 4627 + 96 | 4627 |

In paired values the post-quantum part comes first. A P-384 public key is
an uncompressed point of 97 bytes starting with `0x04`. We suggest suite 1
unless the application requires another suite. The names describe contents
and claim no certification.

## 3. Keys

### 3.1 From seed to key

A secret key is stored only as its seed. Expanded ML-KEM and ML-DSA private
keys are never accepted.

- **Suite 1, decryption.** `x = SHAKE256(seed, 96)`. `x[0:64]` is the
  ML-KEM-768 seed (`d` then `z`). `x[64:96]` is the X25519 private key.
- **Suite 2, decryption.** `x = SHAKE256(seed, 112)`. `x[0:64]` is the
  ML-KEM-1024 seed. Read `x[64:112]` as an unsigned big-endian P-384
  private number. If it is zero or at least the group order, the seed is
  invalid. A generator then draws another seed. For a uniform 48-byte
  string the rejection probability is about 2^-194.
- **Suite 3, decryption.** The seed is the ML-KEM-1024 seed, `d` then `z`.
- **Signing, all suites.** The first 32 bytes are the ML-DSA seed. Suite 1
  adds a 32-byte Ed25519 seed. Suite 2 adds a 48-byte unsigned big-endian
  P-384 private number from 1 to the group order minus 1.

New seeds come from the system's random generator. The two halves of a signing
seed are drawn separately. A key belongs to one suite and one use for life.

### 3.2 Checks on a public key

A reader of a public key rejects it if:

1. its length is not the one in section 2;
2. an ML-KEM key has a coefficient of 3329 or more (the check of FIPS 203,
   section 7.2);
3. an X25519 part, read as a 256-bit little-endian number, is 2^255 - 19 or
   more;
4. a P-384 part is not an uncompressed point on the curve.

For the Ed25519 part, parsing checks length only. Signature verification
uses the runtime's verifier. See section 6 for the interoperability limit.

Key exchange fails, for writer and reader, if an X25519 shared secret is all
zero.

### 3.3 Identifiers

    recipient ID = SHA-256(V || " recipient" || u16(suite) || encryption key)
    signer ID    = SHA-256(V || " signer" || u16(suite) || verification key)

They are public. The same public key has the same ID across files. Anyone
can link two headers that name it. An unverified ID is only a claim.

### 3.4 Keys as text

    hfc0.KIND.SUITE.DATA

- `KIND` is `public-encryption`, `secret-decryption`, `public-verification` or
  `secret-signing`.
- `SUITE` is the suite's name from section 2.
- `DATA` is base64url without padding (RFC 4648, section 5) of
  `key || check`. `key` is the seed or the public key. `check` is the first
  4 bytes of `SHA-256("hfc0." || KIND || "." || SUITE || "." || key)`. It
  finds typing mistakes and offers no security.

A reader rejects padding, other characters, unused bits that are not zero, a
wrong length and a wrong check. A key file is UTF-8 text with exactly one key
on a line of its own. Empty lines and lines that start with `#` are ignored.
Lines end with LF, and one CR before it is allowed. A CR anywhere else, also in a
comment, is an error. The last LF may be missing.
Spaces are allowed in comments, never on the key line.

## 4. Policy

A policy says which suites a program may write and read, for each purpose. The
program gives it to the library. A file never brings its own. This example
uses a fixed ID for illustration. Generate a fresh ID for your own policy.

    hfc0 policy
    id 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
    version 3
    purpose archive write=hybrid-x25519 read=hybrid-x25519,hybrid-p384 signed=yes min-version=1

1. UTF-8 text, at most 65536 bytes. Lines end with LF. A CR is an error. Empty
   lines and lines that start with `#` are ignored. The last LF may be missing.
2. After ignoring comments and empty lines, read the literal `hfc0 policy`,
   then `id` and 64 lowercase hex digits, then `version` and its value,
   on three separate lines. One to 256 `purpose` lines follow. Separate
   words with one space and include every field in the order shown.
3. `id` is 32 random bytes, drawn when the policy is first made. It stays the
   same when the policy changes. `version` goes up with every change.
4. A purpose name is 1 to 63 characters from `a-z`, `0-9`, `.`, `_` and `-`,
   and starts with a letter or digit. The whole name must match. A name may
   appear once.
5. `write` is one suite and must also be in `read`. `read` lists one to three
   suites, each once, in the order of their numbers, joined by commas.
6. `signed` is `yes` or `no`. `min-version` is from 1 to `version`.
7. Numbers are decimal with no sign and no leading zero.

## 5. Writing a file

The writer is given a policy, a purpose, a plaintext, 1 to 64 encryption keys,
a signing key if the purpose says `signed=yes`, and the time.

1. Find the purpose. Its `write` suite is the suite of the file. Every
   encryption key and the signing key must belong to that suite. A signing key
   must be absent if `signed=no`. No recipient may appear twice.
2. Draw a random 32-byte file key `F`. Never use it for a second file.
3. For each recipient, in increasing lexicographic order of the 32 ID bytes
   compared as unsigned bytes, call single-shot HPKE (RFC 9180, base mode)
   with the suite's numbers:
   `info = V || " recipient" || u16(suite) || recipient ID`, empty associated
   data, plaintext `F`. The results are `enc` and the 48-byte `wrapped`.
4. Build the header:

        H = "HFC" || u8(0) || u16(suite) || policy ID (32) || u64(policy version)
            || u64(time) || u8(length of purpose) || purpose
            || u8(signed: 0 or 1) || signer ID (32, only if signed)
            || u16(number of recipients) || entries
        entry = recipient ID (32) || enc || wrapped (48)

5. Derive with HKDF (RFC 5869) using the suite's hash, an empty salt and `F` as
   the input key. An empty salt means as many zero bytes as the hash is long.

        header key  = HKDF(F, info = V || " header", 32 bytes)
        M           = HMAC(header key, H), the full length
        payload key = HKDF(F, info = V || " payload" || M, 32 bytes)

6. Cut the plaintext into pieces of 65536 bytes. The last piece has 1 to 65536
   bytes. An empty plaintext has one empty piece. There are at most 65536
   pieces. Each piece becomes a record with a fresh random 12-byte nonce:

        record = nonce || AES-256-GCM(payload key, nonce, piece,
                     associated data = u64(index from 0) || u8(1 if last, else 0))

   The GCM output is the ciphertext followed by its 16-byte tag.
7. The body is `B = H || M || records`. An unsigned file is `B`. A signed file
   is `B || S`, with `S` from section 6.

When several arguments are wrong, the first applicable group below
determines the error kind. Within a group the message may identify any
one of its errors.

1. Check the call itself. Require a policy, a purpose string, readable
   input bytes, a valid limit, a time within the clock range
   of section 1(4), 1 to 64 encryption keys, and a
   signing key of the right type if supplied. Reject empty key objects.
   *(bad-argument)*
2. Look up the purpose in the policy. If absent, stop. *(not-allowed)*
3. Check the recipients' suites and uniqueness, then whether the signing
   key is required or forbidden and whether its suite matches. *(bad-argument)*
4. Check the plaintext byte count against the writer's limit. *(too-large)*

Only then begin writing. A recipient's key that leads to an all-zero
X25519 secret is *(failed)*.

`M` commits to the file key and to the whole header. The payload key depends on
`M`, so the records of one file cannot be moved under another header.

## 6. Signature

`D = SHA-512(B)`. The context `C` is `V || " file"`.

**Suites 1 and 2** build the message of composite ML-DSA (RFC 10073):

    T = "CompositeAlgorithmSignatures2025" || L || u8(length of C) || C || D

| Suite | L | Object identifier |
| --- | --- | --- |
| 1 | `COMPSIG-MLDSA65-Ed25519-SHA512` | 1.3.6.1.5.5.7.6.48 |
| 2 | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | 1.3.6.1.5.5.7.6.49 |

ML-DSA signs `T` with `L` as its context string. Ed25519 signs `T`. ECDSA signs
`T` with SHA-384. Both halves must be valid.

In suite 2 the file holds the ECDSA signature as `r || s`, unsigned big-endian
integers of 48 bytes each. Here `n` is the P-384 group order. Convert this
pair for tools that expect DER. `r` and `s`
must be from 1 to `n - 1`, and `s` must be at most `(n - 1) / 2`. Otherwise
anyone could turn a valid signature into a second one. A writer that gets a
larger `s` signs again.

**Suite 3** uses ML-DSA-87 alone. It signs `T = V || " pure-1024" || D` with
`C` as its context string.

ML-DSA is the pure form of FIPS 204, never HashML-DSA. Signing uses the
library's normal randomness. This draft leaves the acceptance of unusual
Ed25519 encodings to the runtime. Agreement on the supplied examples
does not settle those cases.

## 7. Reading a file

The reader is given a policy, a purpose, one decryption key, the verification
keys it trusts for this purpose, the time, and a plaintext limit. With valid
arguments it works in this order. Parentheses give the error kind.

0. If the policy has the purpose with `signed=no` and the caller names trusted
   verification keys, stop. *(bad-argument)* The caller expects a check that
   this purpose does not make.
1. Reject input longer than the **file** limit calculated in section 9.
   *(too-large)*
2. Read the structure. Check the magic, version, suite, number ranges, purpose
   name, signed byte, number of recipients (1 to 64), rising recipient IDs with
   no repeats, and that the rest divides into records, with the signature at
   the end if the header says signed. Records other than the last are 65564
   bytes. The last is 28 to 65564, and is 28 only if it is the only one. There
   are at most 65536. *(bad-file)* The plaintext length follows from the
   records. Reject a plaintext longer than the **plaintext** limit. *(too-large)*
3. Check the policy. The caller's purpose must be in it. The file must have the
   same purpose, the same policy ID, a suite in `read`, a policy version from
   `min-version` to `version`, a time no more than 300 seconds ahead of the
   clock, and a signed byte that matches `signed`. *(not-allowed)*
4. If signed, the signer ID must belong to one of the trusted verification keys
   of the same suite. *(not-allowed)* Check the signature. *(failed)*
5. Find the entry with the ID of the decryption key, whose suite must be the
   file's. *(no-key)*
6. Open the entry with HPKE. Derive the keys and compare `M` in constant time.
   Open every record. *(failed)* The classical part of `enc` is a public key
   too, so rules 3 and 4 of section 3.2 apply to it. A breach of them, or an
   all-zero X25519 secret, is reported here. Parse all entries in step 2
   and include them all in the header tag. Only unwrap and check the
   classical point in the selected entry.
7. Only now return the plaintext. No part of it leaves the library before.

A signed file under `signed=no` is refused, so that a caller never mistakes it
for a file whose signature was checked.

A library may also show the header of a file without any key. It then does step 2
only, with 4 GiB as the limit, and marks every field as unverified.

This version buffers files so Open can withhold all plaintext until the
last check. Splitting input into separate files gives each an independent
result. The format supplies no order or completeness check across files.

## 8. What a file does and does not prove

- Opening an unsigned file proves only that nobody without the file key changed
  it. Anyone with the public key can make a new one, and any recipient can
  change what they received.
- A signature covers every byte before it: recipients, purpose, policy, time
  and content. It does not prove when the file was made, that this is the
  newest version, or that it belongs at the place where it was found. Put a name
  or number in the content if that matters.
- A reader with one decryption key cannot tell whether the other entries
  will open. A writer can make a file that only some recipients can open.
- Length, purpose, time, policy ID and version, recipient IDs and any
  signer ID are public. The file does not carry the policy rules.
- Do not use a hash of the file as its identity in a replay check. Someone who
  can break Ed25519 or ECDSA may turn a valid signature into a second one for the
  same content. RFC 10073, section 9.2.2, says so of every composite.
- A decryption key also works on earlier intact files correctly encrypted
  for it. Policy or signature checks can still prevent a library from opening them.

## 9. Limits

A file holds at most 65536 × 65536 bytes (4 GiB) of plaintext. Libraries read
whole files into memory and refuse more than 256 MiB of plaintext unless the
caller raises the limit. With plaintext limit `L`, the file limit is
`L + 28 × pieces + 131072`, where `pieces` is `L / 65536` rounded up,
and at least 1. The 131072 bytes allow for the header, its tag and a
possible signature. They need not all be used.

For portable calls, omit the limit for the default or give a positive
byte count. An explicit zero selects the default in Go. In Python,
TypeScript, Rust and the C reader it permits only empty plaintext.

With random nonces and at most 65536 records under one key, the chance of a
repeated nonce in a file is below 2^-64.

## 10. References

- HPKE, RFC 9180, and draft-ietf-hpke-pq-05 for the KEM numbers
- X-Wing, draft-connolly-cfrg-xwing-kem-11
- ML-KEM with P-384, draft-irtf-cfrg-concrete-hybrid-kems-04
- Composite ML-DSA, RFC 10073
- ML-KEM, FIPS 203. ML-DSA, FIPS 204. HKDF, RFC 5869. AES-GCM, SP 800-38D

Three entries above name draft revisions. Version 0 targets the revisions
listed here. The [test vectors](vectors/README.md) fix expected results for
specific examples. Later revisions do not change this text automatically.

## Appendix A. HPKE where a runtime lacks it

Go 1.27, Python's `cryptography` 49 package and Rust's `hpke` 0.15 crate
provide HPKE with these KEMs. The TypeScript library assembles it from
primitives supplied by WebCrypto and `node:crypto`. The Rust crate names one
earlier revision of each draft in section 10. Its bytes are the same: it passes
the shared cases and exchanges files with the other libraries.

**Suite 1 KEM.** Encapsulate: `(ss_M, ct_M)` from ML-KEM-768, a fresh X25519 key
with public half `ct_X`, `ss_X` the X25519 result. `enc = ct_M || ct_X`.

    secret = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)

**Suite 2 KEM.** The same with ML-KEM-1024 and P-384. `ct_T` is the fresh
uncompressed point and `ss_T` the 48-byte x-coordinate. `enc = ct_M || ct_T`.

    secret = SHA3-256(ss_M || ss_T || ct_T || pk_T || "MLKEM1024-P384")

**Suite 3 KEM.** `enc` and `secret` are those of ML-KEM-1024.

**Key schedule**, base mode, with an empty `psk` and `psk_id`:

    suite_id = "HPKE" || u16(KEM) || u16(KDF) || u16(AEAD)
    Extract(salt, label, x)  = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || x)
    Expand(k, label, x, n)   = HKDF-Expand(k, u16(n) || "HPKE-v1" || suite_id || label || x, n)

    ctx    = 0x00 || Extract("", "psk_id_hash", "") || Extract("", "info_hash", info)
    s      = Extract(secret, "secret", "")
    key    = Expand(s, "key", ctx, 32)
    nonce  = Expand(s, "base_nonce", ctx, 12)

The output is AES-256-GCM with that key and nonce and empty associated data.
