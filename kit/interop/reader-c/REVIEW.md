<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Version 0 reader checks

The reader releases a digest only after every step in
[§7](../../SPEC.md#7-reading-a-file) succeeds. One refusal can hide a
skipped check. The loader may also fail before the reader sees its inputs.
Test each boundary alone, then combine faults to check which error wins.

## Specification table

The first column names a section of [SPEC.md](../../SPEC.md). The rules are
in the order in which they apply. The other readers supply
examples for interoperability. The specification decides each result.

| Section | Rule | C decision or observation |
| --- | --- | --- |
| 1 | Unsigned big endian, literal bytes, 1 through 2⁵³−1 for times and versions, no fallback | `big_endian`, `decimal`, `structure` and the request bounds. Format byte 0 is distinct from the policy version. |
| 2 | Exactly three fixed suites, post-quantum component first | `suites`, `suite_named`, `components`, `unwrap`, `verify`. Entry widths are 1200, 1745, 1648. Signature widths are 3373, 4723, 4627. |
| 3.1 | Secret lengths and seed expansion | `decode_key` and `components` use SHAKE256 for 96 or 112 bytes only for hybrid decryption. The other seeds are used directly. `p384` checks the scalar before multiplication. Generation and lifetime are caller duties. |
| 3.2 | Public keys | OpenSSL imports ML-KEM, including its coefficient check. `canonical_x` checks the little-endian encoding. `p384` requires an uncompressed curve point. Ed25519 text needs no point test. A zero X25519 exchange fails in `combine`. |
| 3.3 | IDs | `import_key` hashes V, the role label, the two suite bytes and the complete public key. |
| 3.4 | Key text | `next_line`, `parse_as`, `decode`, `decode_key`. One key, CR only in CRLF, UTF-8 comments, exact role and suite, unpadded canonical base64url and four check bytes. |
| 4 | Policy source, bytes and lines | Caller supplies policy. `parse_policy` checks 65536 bytes, LF, three ordered lines, lowercase hex, version and 1 to 256 rules. A single document cannot establish ID randomness or version history. |
| 4 | Every rule, even unused ones | `valid_purpose`, `field`, `rule`, `read_list`, `decimal`. Unique names, single spaces, ordered distinct suites containing the write suite, yes or no, canonical positive minimum at most the version. |
| 5 | Writer arguments and header layout | Reader checks only what the bytes can show. `structure` reads H and the entries. `schedule` uses the selected recipient's ID. No writer or randomness test. |
| 5 | File keys, tag and records | `derive` uses the suite hash, empty salt and full tag. `hash_records` supplies a 12-byte nonce, eight index bytes, final flag and 16-byte tag per piece. Nonce generation belongs to the writer. |
| 6 | Signature | `signed_message` uses SHA-512 of the body, suite labels and context. `context_works` tests recognition. `verify` requires ML-DSA, plus Ed25519 or P-384 with SHA-384 in the hybrids. `ecdsa` checks positive r below n and positive s at most floor(n/2) before DER. Unusual Ed25519 cases are left to OpenSSL. |
| 7 | Step 0 | Trusted keys for a known unsigned purpose give `bad-argument`, even before checking file size. An absent purpose stays for step 3. |
| 7, 9 | Step 1 | `file_limit` permits limit + 28 × max(1, ceil(limit / 65536)) + 131072. Reject excess before allocating the file or examining its magic. |
| 7 | Step 2 | `structure` checks HFC, zero format byte, suite, numbers, purpose, flag, optional signer, 1 to 64 strictly ordered entries, tag and signature space. `record_length` checks 1 to 65536 pieces, 65564 bytes except the last, 28 only for an empty file. `bad-file` precedes the plaintext check for `too-large`. |
| 7 | Step 3 | Match caller purpose, policy ID, read suite, inclusive version interval, time at most now + 300 and exact signing mode. Otherwise `not-allowed`. |
| 7 | Step 4 | For signed files, find a trusted verification key by suite and ID or return `not-allowed`. A rejected signature gives `failed` before using the decryption key. |
| 7 | Step 5 | `unseal` requires matching decryption suite and recipient ID or returns `no-key`. |
| 7 | Step 6 | Only the selected entry goes to `unwrap`. Check its classical point here, derive keys, compare the entire tag with `CRYPTO_memcmp` and authenticate every record. Any failure gives `failed`. |
| 7 | Step 7 | Only the length and a completed SHA-256 digest are reported. No inspect mode or plaintext output. |
| 8, 9 | Scope and limits | No replay, freshness, other-recipient or nonce uniqueness claim. Default 256 MiB, maximum 4 GiB. Limits concern sizes, not guaranteed allocation. |
| 10, Appendix A | Fixed revisions and Appendix A | `combine` uses the specified order of both secrets, points and label. Suite 3 uses the ML-KEM result directly. `labeled` and `schedule` use base mode, suite IDs, empty PSK and PSK ID, a 32-byte key and a 12-byte nonce. `decrypt` uses empty AAD for the wrapped key. |

## Function contracts

These are code readings. `Bytes` borrows its storage throughout a call.
Every nonempty span points to that many live bytes. Fixed-size array
parameters need their full stated capacity. Unless noted, a Boolean
indicates success and output is usable only on success. Only the caller
frees its inputs. All suite pointers come from the three constant entries.
Cleanup here describes calls on particular buffers. Copies can remain in
the process or the provider.

| Functions | Preconditions, results and cleanup |
| --- | --- |
| `same`, `take`, `big_endian` | Compare equal lengths only. A take returns a subspan and advances by at most the remaining size, or returns null without moving. Integer reads use at most eight bytes. A missing positive integer decodes as zero and is refused. |
| `hex32` | Read 32 bytes. Write 64 ASCII digits and one terminating zero to a separate buffer. The two indexes into the digit string are at most 15. |
| `main`, `usage`, `open_command` | Arguments live until exit. Count paired options before allocating trust slots. Each loaded file has one owner through cleanup, including on a later error. Exit 0, 1 or 2. The vector adapter replaces the process. |
| `load`, `discard` | A regular file and a cap. Close every acquired descriptor. Transfer a heap buffer to the caller, reading at most 1 MiB per call and checking EOF. Call `OPENSSL_cleanse` on key buffers before free. |
| `run_cases`, `frame`, `evaluate` | One public test frame per iteration, unsigned 32-bit lengths. At most remaining bytes / 4 fields. Free field views before wiping and freeing the frame. Dispatch only on the right arity. Reject incomplete batches with 2. |
| `key_case`, `public_matches` | Parse fixture spans, compare public kind, suite and exact bytes for secrets. Print only the verdict or public metadata. Release both keys on every path. |
| `file_keys`, `unwrap_case` | Five or four fields from `evaluate`. Check lengths and suite before using fixed arrays. Return a literal comparison result and wipe derived material even on failure. |
| `decimal`, `valid_purpose` | Compare the digit with the cap before subtracting it. Bound the accumulator before multiplying by ten. Test the entire 1 to 63 byte name. |
| `next_line`, `prefix`, `field` | Consume the caller's cursor only within the span. Return a line or field view, or test a literal. `utf8_length` reads at most four bytes, and a test counts every valid spelling. Non-comment fields use ASCII grammars. |
| `read_list`, `rule`, `parse_policy`, `select_policy` | Bits 1 through 3 only. One borrowed name per rule, bounded before indexing. The result owns the 32 decoded ID bytes and scalars. A zero version marks an invalid document. With a positive version an empty mask means no matching purpose. |
| `decode`, `decode_key` | At most 2689 + 4 raw bytes, up to two spare decoded bytes, at most 3592 padded characters plus NUL. These lengths fit int. Wipe both work buffers and checksum. |
| `parse_key`, `parse_as`, `release_key` | An unused output slot, a specified role or any role. Initialize before parsing. Caller releases both OpenSSL handles even on partial import. Prefix length comes from checked formatting of literals. |
| `suite_named`, `sha256`, `from_params` | Return a borrowed suite or null, fill 32 bytes from two spans, or return an owned EVP key or null. Local contexts and any failed partial key are freed. |
| `p384`, `canonical_x`, `peer_key` | A 48-byte scalar and writable 97-byte point, or an existing 97-byte point. X uses exactly 32 bytes. Return an owned key or null, or a Boolean for X. Free group, point, numbers, builder and parameters. Clear private copies. |
| `classical`, `components`, `import_key` | The role and suite determine the raw length. Split at 32 or 64 seed bytes, or at the ML public width. No extra component for suite 3. Handles belong to the output key. Wipe the 112-byte expansion. Hash public bytes only after import succeeds. |
| `hkdf`, `derive`, `labeled`, `schedule` | Caller provides 12, 32 or 48 bytes as requested. Release KDF and context. Check MAC length before copying into the payload label. Each addition must fit remaining label space. Context is at most 97 bytes. Clear the PRK. |
| `combine`, `unwrap` | A decryption key, exactly one encapsulation and 48 wrapped bytes. ML takes 1088 or 1568 bytes. Only a hybrid leaves a point. Demand 32 or 48 DH bytes and 32 decapsulated bytes. Free peer and contexts. Wipe scratch secrets. Caller clears the 32-byte result. |
| `decrypt`, `hash_records` | AAD length 0 or 9. Input after nonce is 16 through 65552 bytes. Output capacity is 32 for wrapping or 65536 for records. Check exact update and final lengths. Structural checks bound index at 65535. Free contexts and clear plaintext scratch on both outcomes. |
| `signed_message`, `check`, `context_works` | 64 digest bytes plus fixed labels fit 192 bytes. Return used length. Verification preserves OpenSSL's three outcomes. The single-threaded self-test caches per suite, signs into at most 4627 bytes and frees its temporary key and contexts. |
| `ecdsa`, `verify` | Trusted verification key and exact suite signature. Split only at fixed widths. Two 48-byte integers transfer to the signature only on successful set0. Free untransferred numbers, order, signature and allocated DER. |
| `file_limit`, `record_length` | Cap at 2³² before computing file space in uint64. Maximum 4296933376. Subtract one only after a minimum check. The number of full pieces times 65564 never exceeds the input. |
| `check_arguments`, `structure` | The selected policy is a value. Step 0 needs only the trust count. The envelope borrows file spans. At most 64 × 1745 entry bytes. Check trailer room before subtraction. |
| `authorize`, `check_signature`, `unseal`, `open_file` | The request supplies one span per trusted key. Keep at most one matching signer and release all parsed keys. Wipe the file key, derived keys and digest. Return a literal error or the caller's 96-byte success buffer. |

## What the tests showed

**Shown by a run.** The original CLI read the file size before step 0.
With an unsigned purpose, a trusted key and a 131101-byte file at a zero
plaintext limit, it printed `too-large`. The in-process reader gave
`bad-argument`. Both now give `bad-argument`. Changing just the purpose to
one absent from the policy gives `too-large`. See
`test_trust_before_file_limit`. The previous ordering vector used a 1335-byte
file. It crossed the plaintext limit but fit the file limit.

Reading the raw policy in each step would preserve a smaller request type
but would parse a signed request repeatedly. Selecting once also lets the
CLI apply step 0 before the file allocation. Invalid documents cannot leave
a partially selected rule behind.

**Shown with test doubles.** A one-byte read followed by early EOF now
leaves only one byte to clear. A negative result from setting the GCM tag
stops before finalization. This exercises failure handling without assuming
the installed provider will produce that result. The tests also force a
failed context self-test, changed exported public bytes, a zero exchange
result and a curve check error. All substitutions are local to `test_checks.c`.

**Read from the source and local OpenSSL 3.6.4 manuals.** Import,
decapsulation and agreement require positive status. Signature verification,
the curve test, KDF and tag installation require 1. Verification under the
wrong self-test context must return exactly 0. A negative status is an error.
Pointer results are checked before use. The named group owns its order.
The two BIGNUMs passed to set0 become the signature's only on success.
The KDF and parameter constructors borrow input storage for the duration of
their calls. No provider result sets a variable copy length without a bound.

### One omitted check per trial

The trials used temporary copies with a fixed set of 154 reader decisions. They replayed
the public vector batch and the CLI tests' fixture calls against a control,
then selected one omitted condition at a time. A comparison still consumed
its field. This matters for tests of literal labels. A shifted cursor could
otherwise reject a perfectly good line for an unrelated reason. The tests
also ran the C assertions. The temporary programs accepted only test
selections and were discarded.

| Source | Trials | No difference before | No difference after | Examples of added cases |
| --- | ---: | ---: | ---: | --- |
| policy.c | 37 | 12 | 0 | Equal-width label edits, decoded Unicode limits, zero version, empty read list |
| keys.c | 8 | 2 | 0 | Comment-only key, non-URL alphabet before decoding |
| suites.c | 11 | 6 | 0 | Zero scalar before multiplication, point width, provider export and curve errors |
| envelope.c | 46 | 8 | 0 | Short IDs, direct request limits, matching ID from a different suite |
| signature.c | 10 | 6 | 0 | Integer and width checks before DER, context test failure |
| hpke.c | 8 | 7 | 0 | Record and entry lengths, key role, zero exchange result |
| main.c | 7 | 3 | 0 | Non-regular input, unknown option, size check before allocation |
| cases.c | 27 | 21 | 0 | Missing and extra fields, inconsistent fixture metadata and intermediates |
| **Total** | **154** | **65** | **0** | |

The initial run had 67 differing fixture results, 6 failing boundary
assertions and 16 safety stops. The final run had 93 differing fixture
results, 6 failing boundary assertions, 31 failing direct tests, 4 unsigned
arithmetic diagnostics and 20 safety stops. A repeat after
simplification gave the same result.

**Scope of the count.** A safety stop means the test reached a precondition
that the temporary harness guarded before an invalid access, excessive
allocation or use of missing data. It establishes reachability. It does
not establish a changed final verdict. The 20 stops covered UTF-8 decoding,
unknown read and write suites, policy ID width and rule count, key data
width, both suite bounds, absent purpose length and signing flag, signature
space, missing trusted signer, short GCM input, unknown and missing options,
two batch arities, field count and short batch prefix and body.
The 154 decisions cover format, request, verification and fixture checks.
They count shared predicates once and exclude loop control, fixed constants
and individual allocator, system call and provider failure sites.

### How the text has changed since the review

* §3.4 now allows spaces in comments and forbids them on the key line.
  A stray CR is forbidden even in a comment.
* §7 starts with an already supplied policy and keys. It does not place
  malformed text or path errors in the numbered order. For readable inputs
  within their loader caps the reader defers an invalid policy to step 3,
  parses trusted keys at 4 and the decryption key at 5. Path and loader
  errors may precede those steps. A caller could instead parse every argument
  before starting step 0. The specification should distinguish the two.
* §9 now distinguishes an omitted limit from an explicit zero. The C
  command defaults to 256 MiB. Zero allows only empty plaintext, with a
  file allowance of 131100 bytes. In Go zero selects the default.

### Repeating the checks

Run `make check`, `make properties SEED=16` and `make allocations` here.
Seed 16 checked 4329 cases including 4096 combined file requests. The
remaining inputs came from the agreement suite. The allocation run matched
531 cases and counted zero live OpenSSL blocks after cleanup. It cannot
establish the absence of leaks on unexercised paths or in other allocators.
The size test simulated a 32-bit SIZE_MAX. The 4 GiB check exercises
arithmetic without allocating a file that large.
