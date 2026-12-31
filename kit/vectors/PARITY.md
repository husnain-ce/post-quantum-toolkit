# Version 0 across the four libraries

The portable interface is the public Go package, Python's package exports,
TypeScript's package entry point and the public items of the Rust crate. The tables use the names callers see. Python
uses keyword arguments after the input. Go takes an options struct. TypeScript
takes an options object. A TypeScript operation that generates or parses keys,
seals or opens returns a promise. Its policy, inspection and size calls are
synchronous. Go returns a result and an error. Python and TypeScript raise or
reject on failure. Rust takes an options struct, returns a `Result` and has no
asynchronous calls.

## Keys

All four use the types `DecryptionKey`, `EncryptionKey`, `SigningKey` and
`VerificationKey`. Each key has exactly one role and suite. Generation requires
a suite name. There is no default suite. Key text is UTF-8 as described in
[SPEC section 3](../SPEC.md#3-keys).

| Operation | Go | Python | TypeScript | Rust |
| --- | --- | --- | --- | --- |
| Suite names, in order | `HybridX25519`, `HybridP384`, `Pure1024` | Strings `hybrid-x25519`, `hybrid-p384`, `pure-1024` | Same strings in `SUITE_NAMES`, type `SuiteName` | `HYBRID_X25519`, `HYBRID_P384`, `PURE_1024`, all in `SUITE_NAMES` |
| Generate recipient secret | `GenerateDecryptionKey(suite)` | `DecryptionKey.generate(suite)` | `generateDecryptionKey(suite)` | `DecryptionKey::generate(suite)` |
| Generate signer secret | `GenerateSigningKey(suite)` | `SigningKey.generate(suite)` | `generateSigningKey(suite)` | `SigningKey::generate(suite)` |
| Parse recipient secret | `ParseDecryptionKey(text)` | `DecryptionKey.parse(text)` | `parseDecryptionKey(text)` | `DecryptionKey::parse(text)` |
| Parse recipient public key | `ParseEncryptionKey(text)` | `EncryptionKey.parse(text)` | `parseEncryptionKey(text)` | `EncryptionKey::parse(text)` |
| Parse signer secret | `ParseSigningKey(text)` | `SigningKey.parse(text)` | `parseSigningKey(text)` | `SigningKey::parse(text)` |
| Parse signer public key | `ParseVerificationKey(text)` | `VerificationKey.parse(text)` | `parseVerificationKey(text)` | `VerificationKey::parse(text)` |
| Accepted text inputs | `string` | `str` or `bytes` | `string` or `Uint8Array` | `impl AsRef<[u8]>`, so text or bytes |
| Parse any kind | Choose a typed parser | `parse_key(text)` returns `AnyKey` | Choose a typed parser | Choose a typed parser |
| Get the public half | `Public()` | `public` | `publicKey` | `public()` |
| Identify the key | Public half's `ID()`, `Suite()` | Both halves have `id`, `suite`, `KIND` | Both halves have `id`, `suite` | Public half's `id()`, `suite()` |
| Convert ID to lowercase hex | `ID` is 32 bytes, use `String()` | 32 bytes, use `.hex()` | Already 64 hex digits | `Id` is 32 bytes, use `to_string()` |
| Export public text | `String()` | `to_text()` | `toString()`, `toJSON()` | `to_string()` |
| Export secret text | `SecretText()` | `secret_text()` | `exportSecretText()` | `secret_text()`, erased when dropped |
| Display a secret | `String()`, `MarshalText()` show kind, suite and a hidden marker | `repr` shows type, suite and ID. Pickling raises `TypeError` | `toString()`, `toJSON()` and console inspection show type, suite, ID and a hidden marker | `Display` and `Debug` show kind, suite and a hidden marker |

Python also has checked constructors `EncryptionKey(suite, key)`,
`VerificationKey(suite, key)`, `DecryptionKey(suite, seed)` and
`SigningKey(suite, seed)`. Public bytes are available as `key`.
Python exposes these values and a union parser for code that handles multiple
roles. The other packages keep their constructors private. Use typed text
parsers for portable code. Compare IDs across languages. Python compares
keys by public identity, while Go pointers and JavaScript references have
object identity. Rust compares public keys by value. Its secret keys cannot be
compared or copied.

## Policies

| Operation | Go | Python | TypeScript | Rust |
| --- | --- | --- | --- | --- |
| Create version 1 with a random ID | `NewPolicy(purpose, suite, signed)` | `Policy.new(*purposes)` | `newPolicy(purposes)` | `Policy::new(purpose, suite, signed)` |
| Creation rule | One purpose, reads its write suite, minimum 1 | `Purpose(name, write, read, signed, min_version=1)` with a tuple of suites | List of `NewPurpose` objects with `name`, `suite`, `signed`. Each reads its write suite, minimum 1 | Same as Go |
| Parse a complete policy | `ParsePolicy(text)` takes a string | `Policy.parse(text)` takes str or bytes | `parsePolicy(document)` takes a string or Uint8Array | `Policy::parse(text)` takes text or bytes |
| Export the document | `String()` | `to_text()` | `toString()` | `to_string()` |
| Identity and highest version | `ID()`, `Version()` | `id`, `version` | `id`, `version` | `id()`, `version()` |
| Enumerate purposes | Read the exported document | `purposes` contains rules | `purposes` contains names | Read the exported document |
| Look up one purpose | `RequiresSignature(purpose)` returns a boolean or `not-allowed` | `purpose(name)` returns a rule or raises `not-allowed` | `rule(purpose)` returns a `PurposeRule` or `undefined` | `requires_signature(purpose)` returns a boolean or `not-allowed` |
| Other policy queries | `SignsAny()` for service configuration | `leaves_unsigned(name)` and `check(wanted, claim, now)` for header checks | Read `name`, `write`, `read`, `signed`, `minVersion` from the rule | `signs_any()` |

Python also exposes `Policy(id, version, purposes)` with a tuple of rules.
Its `check` method takes the Python policy module's `Claim` record. It checks
claims against policy alone. Use `open` for verification. Go's short constructor
fits its single-purpose command. The others support multiple purposes at
creation. For mixed read suites or later versions, all four accept the same
document with 1 to 256 purposes, up to 65536 bytes.

## Files and options

| Operation or argument | Go | Python | TypeScript | Rust |
| --- | --- | --- | --- | --- |
| Input bytes | `[]byte`, keep unchanged through return | `bytes`, `bytearray`, `memoryview`. Mutable inputs are copied | `Uint8Array` including Buffer. Seal and open snapshot input before awaiting | `impl AsRef<[u8]>`, borrowed during the call |
| Write | `Seal(plaintext, SealOptions)` | `seal(plaintext, ...)` | `seal(plaintext, SealOptions)` | `seal(plaintext, &SealOptions)` |
| Read | `Open(file, OpenOptions)` | `open(file, ...)` | `open(file, OpenOptions)` | `open(file, &OpenOptions)` |
| Required for both | `Policy`, `Purpose` | `policy`, `purpose` | `policy`, `purpose` | `policy`, `purpose`, taken by `new` |
| Write to 1 to 64 distinct public keys | `To` slice | `recipients` iterable, consumed once | `recipients` array | `recipients` slice |
| Sign exactly when required | `Sign`, default nil | `signing_key`, default None | `signingKey`, default undefined | `signing_key`, default `None` |
| Required to open | `Key` | `key` | `key` | `key`, taken by `OpenOptions::new` |
| Trusted verification keys, default empty | `Trust` slice | `trusted_signers` iterable, consumed once | `trustedSigners` array | `trusted_signers` slice |
| Clock by default | `Now`, zero `time.Time` uses clock | `now`, None uses clock | `now`, undefined uses clock | `now`, `None` uses clock |
| Plaintext limit for seal and open | `MaxPlaintext` in bytes | `max_plaintext` in bytes | `maxPlaintext` in bytes | `max_plaintext` in bytes |
| Omitted limit is 256 MiB | `DefaultMaxPlaintext` | `DEFAULT_MAX_PLAINTEXT` | `DEFAULT_MAX_PLAINTEXT` | `DEFAULT_MAX_PLAINTEXT` |
| Explicit zero | Default, so an unfilled options field works | Empty plaintext only | Empty plaintext only | Empty plaintext only |
| Largest encoded input for a given limit | `MaxFile(limit)`. Invalid limit returns 0 | `file_limit(max_plaintext)`. Invalid limit raises `bad-argument` | `fileLimit(maxPlaintext)`. Invalid limit throws `bad-argument` | `file_limit(max_plaintext)`. Invalid limit returns `bad-argument` |
| Inspect without a key | `Inspect(file)` returns `*UnverifiedHeader` | `inspect(file)` returns `UnverifiedHeader` | `inspect(file)` returns `UnverifiedHeader` with `verified: false` | `inspect(file)` returns `UnverifiedHeader` |
| Opened result | `*Opened` with `Plaintext` and `Header` | `OpenedFile` with `plaintext` and fields on the result | `OpenedFile` with `plaintext` and `header` of type `VerifiedHeader`, `verified: true` | `OpenedFile` with `plaintext` and `header` of type `Header` |
| Header fields | `Suite`, `PolicyID`, `PolicyVersion`, `Time`, `Purpose`, `Recipients` | `suite`, `policy_id`, `policy_version`, `time`, `purpose`, `recipient_ids` | `HeaderInfo` has `suite`, `policyId`, `policyVersion`, `time`, `purpose`, `recipientIds` and `signerId` | `suite`, `policy_id`, `policy_version`, `time`, `purpose`, `recipient_ids` |
| Signer | `Signed` boolean and `Signer` ID, zero if unsigned | Inspected `signer_id` or opened `signer` verification key. None if unsigned | `signerId` is undefined if unsigned | `signer_id` is `None` if unsigned |

Read the plaintext field explicitly. Go's `fmt`, JSON and XML, Python's
`repr`, TypeScript's ordinary inspection and JSON, and Rust's `Debug` hide it. TypeScript
object spread also omits the field. Explicit copies and [debug output](../docs/secrets.md)
may still contain it.

The Go clock value converts to UTC seconds. Python, TypeScript and
Rust take whole seconds directly. Valid times run from 1 through 253402300799, the end of
the year 9999, so milliseconds give `bad-argument`. The reader
allows 300 seconds of clock skew. The zero Go time differs from the Unix epoch.
No trusted keys are allowed for unsigned purposes. A signed purpose needs a
matching trusted key. Inspection checks structure only, up to the format limit.

Use positive limits up to 4 GiB or omit them for portability. Python,
TypeScript and Rust can distinguish omission from zero and can require empty
content. Pass zero to Go's size helper for the default. Omit the argument in
Python and TypeScript, and pass `None` in Rust. Read one byte past the calculated size to detect excess input. Runtime
memory and array limits still apply, particularly in 32-bit processes.

Go allows empty structs and nil pointers. For either, key and policy accessors
return zero IDs, zero versions, an empty suite or secret text, nil public keys
and false for `SignsAny`. Display strings are `[empty key]` and `[empty policy]`.
Calls requiring a usable value, including `RequiresSignature`, give
`bad-argument`. A typed nil error gives an empty kind and displays `<nil>`.

Rust's types leave no room for some mistakes: a missing policy or key, an empty
key, a key of the wrong role, or a limit or time below zero.

## Errors and messages

Use the kind for decisions. The words are for the person reading the error.
A failed open returns no plaintext. The [writer](../SPEC.md#5-writing-a-file)
and [reader](../SPEC.md#7-reading-a-file) have separate diagnostic orders.

| Classification | Go | Python | TypeScript | Rust |
| --- | --- | --- | --- | --- |
| Error object | `*Error{Kind, Message}`, `Error()` prefixes `hfc` | `HybridFileError(kind, message)`, `str` gives the message | `HybridFileError(kind, message)`, fields `kind`, `message`, `name` | `Error`, `Display` gives the message |
| Get the kind | `KindOf(err)` follows wrapping, empty for unrelated errors | `error.kind` is an `ErrorKind` string enum | `error.kind` is an `ErrorKind` string literal | `err.kind()` is an `ErrorKind`, `as_str()` gives the code |
| Input exceeds the size allowance | `TooLarge` | `TOO_LARGE` | `too-large` | `TooLarge` |
| Invalid file structure | `BadFile` | `BAD_FILE` | `bad-file` | `BadFile` |
| Policy, purpose or trust refuses the file | `NotAllowed` | `NOT_ALLOWED` | `not-allowed` | `NotAllowed` |
| No entry for this decryption key | `NoKey` | `NO_KEY` | `no-key` | `NoKey` |
| Cryptographic operation failed | `Failed` | `FAILED` | `failed` | `Failed` |
| Invalid key document or wrong key role | `BadKey` | `BAD_KEY` | `bad-key` | `BadKey` |
| Invalid policy document | `BadPolicy` | `BAD_POLICY` | `bad-policy` | `BadPolicy` |
| Invalid call or options | `BadArgument` | `BAD_ARGUMENT` | `bad-argument` | `BadArgument` |
| Unavailable runtime support | Go 1.27 required at build time. Operation failures use `Failed` | `UnsupportedAlgorithm` for missing vendor support, `SelfTestError` for a failed self-test | `UnsupportedRuntimeError(problem)` recommends Node 24.8 or later or Bun 1.4.2 or later | Rust 1.89 required at build time. The program panics if the system gives no random bytes while it encrypts a file key. Elsewhere that is `Failed` |

The literal codes in the TypeScript column are the values of the corresponding
Go and Python constants, and what Rust's `as_str()` returns. A structural error can say which field to fix.
A policy error can identify a missing purpose, version, suite, signature
requirement, untrusted signer or time problem. A failed open gives the same
message for every cryptographic check within each library. A writer may
recommend replacing an unusable recipient key. No diagnostic prints key
material. Runtime errors are separate in Python and TypeScript so the caller
can change its installation. In particular, the following messages give
different advice for the same kind.

| Situation | Go | Python | TypeScript | Rust |
| --- | --- | --- | --- | --- |
| Caller exceeds the plaintext limit | Gives the byte limit. Suggests splitting or raising it | Suggests raising `max_plaintext` or splitting | Gives the byte limit. Suggests raising `maxPlaintext` | Gives the byte limit. Suggests splitting or raising it |
| No matching recipient | Says the file was made for a different key | Also suggests using the intended key | Specifies that the missing key is a decryption key | Says the file was not made for this key |
| Verification fails | Mentions changes, damage or other keys | Asks for a fresh copy from the sender | Mentions changes or damage | Mentions changes, damage or other keys |
| Writer cannot use a recipient | Asks for another key | Asks the owner for another key | Says a recipient key may be unusable. This covers other writer failures too | Asks for another key |

The libraries can name their own options. They leave recovery to the caller.
The commands use the fixed limits and give the advice below.

Python's `Purpose` and `Policy` validate complete policy values and report
`bad-policy` for invalid fields. Go's `NewPolicy`, Rust's `Policy::new` and
TypeScript's `newPolicy` treat invalid individual arguments as `bad-argument`. TypeScript
additionally parses the assembled document, so an empty list or duplicate
purpose gives `bad-policy`. The commands treat a mistyped purpose on
`policy` as wrong use. For non-text arguments to document parsers, Go and Rust check
the type at compile time, Python reports the document's kind, and TypeScript
checks the JavaScript argument type first.

## Commands

Use the same options in the six shared commands. File options take paths.
Put the key kind directly after `keygen`, and put a value after each option
that takes one. No command accepts a plaintext limit or a clock override.

| Operation | Go | Python | TypeScript | Rust |
| --- | --- | --- | --- | --- |
| Launch | `hfc` | `python -m hybrid_file_crypto` | npm's `hfc` | `hfc` |
| Help | `help`, `-h`, `--help`, command followed by `-h` or `--help` | Same, with command-specific argparse help | Same, with the common usage text | Same, with the common usage text |
| Package version | `--version` | Same | Same | Same |
| A secret key that other users can read, on POSIX | Works, with a line on standard error | Same | Same | Same |
| `keygen encryption` or `keygen signing` | `--suite NAME --out FILE` | Same | Same | Same |
| `policy` | `--purpose NAME --suite NAME --out FILE`, optional `--signed`, default unsigned | Same | Same | Same |
| `seal` | `--policy FILE --purpose NAME --to PUB --in FILE --out FILE`. Repeat `--to`. Add `--sign KEY` for signed purposes | Same | Same | Same |
| `open` | `--policy FILE --purpose NAME --key KEY --in FILE --out FILE`. Repeat `--trust PUB` for signed purposes | Same | Same | Same |
| `inspect` | One file path, no key or policy | Same | Same | Same |
| `id` | One key file of any kind. Prints the key ID alone, never a seed | Same | Same | Same |
| Successful key generation | Prints secret and public paths and ID | Prints the ID | Prints paths and ID | Prints secret and public paths and ID |
| Successful policy and seal | Quiet | Quiet | Prints output path. Policy includes ID | Quiet |
| Successful open | Prints the signer ID, or a warning that the file is not signed | Same | Same, after the output path | Same as Go |
| Inspection | Unverified fields, UTC time formatted as RFC 3339 | Unverified fields, integer seconds and UTC calendar time where representable | Unverified fields, integer seconds | Same as Go |
| Refusal text | `hfc` and a human message, sometimes a path | argparse usage or `hfc` with a kind for library errors. File errors name the option | Usage or `hfc` with a trailing kind for library errors. File errors can name a path and OS code | `hfc` and a human message, sometimes a path |
| POSIX output mode | Requests and checks 0600 for all files | Checks 0600 for secrets and plaintext. Other files use 0666 subject to umask | Same as Python | Same as Go |
| Publication | Hard link, then exclusive creation if links are unavailable | Same on POSIX. Windows rename refuses an existing destination | Same as Go | Same as Go |
| Other commands | `census`, `plan`, `serve` | Use the Go executable | Use the Go executable | Use the Go executable |

The extra status lines, date rendering, help layout and option syntax follow
the individual command implementations. Use the exit code for scripts.
Go's flag parser also accepts single-dash long options and explicit boolean
values. Python, TypeScript and Rust use their own long-option parsers. For portable
commands use double dashes, spell `--signed` as a switch, give nonempty
values and give each scalar option once. Repeating `--signed` is wrong use,
even with the same value. A second key, policy or output path cannot
silently replace the first. The collection options are `--to` and
`--trust`. Go also accepts multiple retirement targets.

- Exit 0 means success, 1 means an operation failed, 2 means wrong use,
  including `bad-argument`. A malformed file, policy or key is an operation
  failure. Python's argparse can print usage with a parser error. Node may
  print runtime warnings even on success.
- Before parsing, all four refuse an argument containing
  `secret-decryption.`, `secret-signing.` or `hfc0.secret-`. They warn that
  shell history may hold the key and recommend replacing it. They never
  repeat the argument.
- A key or policy file may occupy at most 1 MiB on input. The policy parser
  still enforces 65536 bytes. Content reads stop at the encoded file limit
  for 256 MiB of plaintext plus one byte. Go and Rust can use the tighter
  plaintext bound for `seal`. Library operations still check actual plaintext size.
  The command recommends the library for larger files. The library can
  recommend changing the caller's limit.
- Argument parsing, filesystem access and library calls are separate.
  Go and Rust can reject an existing output or invalid policy before reading
  content.
  Python and TypeScript load content first. With several broken paths the
  first reported file can therefore differ. The shared error order applies
  once the writer has its arguments.
- `keygen` writes the secret to FILE and the public half to FILE.pub.
  No command replaces a file. Windows inherits access from the directory.
  The [shared Windows cases](windows-names.json) specify refused devices,
  streams, ordinary names and the exact refusal sentence on all platforms.
  Go and Rust keep their stricter mode for public files. In a private directory on
  POSIX, Python and TypeScript allow sharing public files according to umask.
- A hard link publishes a complete file in one step. An exclusive copy
  cannot replace an existing file, but readers may see a partial copy.
  Wait for exit 0. On SIGINT, SIGTERM or a write error, cleanup covers
  both halves of a key pair and any temporary or partial output.
  [Cleanup can fail](../docs/output.md). A failure, SIGKILL or power loss
  can leave any of these files, including secret keys or plaintext.

## Go operations for an archive or local service

These tools live in one executable so the same planner, report format and
service can be used with files from all four libraries.

| Command | Arguments and defaults | Result and limits |
| --- | --- | --- |
| `census` | One or more directories, optional `--json` | Text by default. Reports unverified counts, bytes, policies, keys and file groups. At most 1,048,576 distinct keys and policy versions combined |
| `plan` | Directories, `--retire` followed by one or more full hex key IDs or suite names, `--per-night SIZE`, optional `--goal exposure` or `--goal nights`, optional `--json` | Text and exposure by default. Positive integer bytes with optional B, KB, MB, GB, TB, KiB, MiB, GiB or TiB. At most 1,048,576 matching files. Lists oversized files separately |
| `serve` | Required `--socket PATH --policy FILE`. Give `--key KEY` to open, repeated `--to PUB` to seal, or both. Optional `--sign KEY` and repeated `--trust PUB` | Local Unix socket on macOS or Linux. Requires the keys to fit the operation and policy. An unsigned purpose uses no signature keys |

Both archive commands accept directories before flags and `--` before
remaining paths. They ignore unrelated files, symbolic links and special
files. A broken HFC header, an unreadable entry or a subtree beyond 128
levels is listed once and skipped. A skipped folder counts as one problem.
The commands finish the partial report, mark it incomplete and exit 1.
JSON includes `errors` with `path` and `reason`, `error_count` and
`incomplete`. An incomplete plan makes no shortest-schedule claim. A change
between census passes, a counting limit or an output failure can stop the
report. Use a stable tree.

The [local service](../docs/service.md) exposes GET `/v0/health` and POST
`/v0/seal` and `/v0/open`. Each POST needs one `purpose` query parameter and
an `application/octet-stream` body. The handler sets `HFC-Signature` to
`signed ID`, `verified ID`, `unsigned` or `none` for health and errors.
It returns JSON errors with `error` and `message`. Besides library kinds it
can report `not-found`, `wrong-method`, `busy` or `timeout`. A busy response
asks the client to retry in one second.

The service allows 256 MiB of plaintext, four concurrent operations and
32 connections. It sets an 8 KiB header limit. Headers and waiting for a
turn each get five seconds. Reading the body gets 60 seconds after admission.
The write deadline is 125 seconds from handler entry, including the wait,
read and processing. Idle connections get 30 seconds and shutdown gets ten.
The command has no flags to raise these limits.

## Evidence to rerun

`make exchange` in `kit` also runs [ten groups of command cases](../interop/command_edges.py).
They check record, policy and key sizes, repeated purposes, suite order,
key encoding, purpose names, policy and format versions and recipient count.
The commands use fixed size limits. The [reader model](../interop/model/README.md)
checks explicit zero through the library calls.

[Shared command cases](command-cases.json) cover help, option mistakes and
exit codes. [Writer cases](seal-errors.json) cover 16 individual faults and
110 compatible pairs. Each row gives the first fault, a second fault or
an empty string, and the expected kind. A call starts with a signed purpose,
one valid recipient, one byte of data and a one-byte limit. The cases change
the policy, time, limit, recipient count or type, signer type, purpose,
recipient suite or uniqueness, signature requirement or suite, or input size.
The `extra` case uses an unsigned policy. The `many` case starts with 65 keys.
Mutually exclusive values of a field and combinations requiring a recipient
when there are none are omitted. Each language constructs its own arguments
and checks the same expected kind. Rust runs the 72 rows that its types can
express. The three additional case tables contain
no key material.
