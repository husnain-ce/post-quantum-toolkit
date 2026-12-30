<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Where the bytes go

Keep logs, crash reports and debuggers away from live keys and file
contents. An explicit export returns the secret in plain text. A debugger
can also read local variables and object fields. No runtime here promises
to erase every copy.

## During a call

| Value | Go | Python | TypeScript |
| --- | --- | --- | --- |
| Seed | `keys.Generate` or `ParseSecret` stores it behind a function. The suite reads it to derive the public key, unwrap or sign | `_SecretKey` keeps `_seed` from generation or parsing. The suite derives the public half, unwraps or signs | `DecryptionKey` and `SigningKey` keep `#seed`. Public key derivation, unwrap and signing import it into the runtime |
| Shared secret | `crypto/hpke` handles it inside Seal or Open | The HPKE provider handles it inside seal or open | `kem.ts` returns bytes used by `keySchedule` in `hpke.ts`. The derived key and nonce serve one wrap or unwrap |
| File key | `envelope.Seal` draws it, wraps for each recipient and calls `Derive`. On read, `decrypt` unwraps once and calls `Derive` | `seal` draws it, then calls `_wrap_all` and `file_keys`. On read, `_decrypt` unwraps and derives | `seal` shares a draw among the wrap promises. `assemble` derives the keys. `decrypt` unwraps and derives on read |
| Header and payload keys | `schedule.keys` computes the tag. `Records` holds the cipher through the final record | `derive_file_keys` computes the tag. `RecordCipher` uses the payload key through the final record | `deriveFileKeys` returns both keys and the tag internally. The record loop uses the payload key |
| Plaintext | Seal reads the caller's slice. Open appends to a private buffer until success, then returns `Opened.Plaintext` | Seal takes an immutable snapshot. Open writes to a private buffer and returns `OpenedFile.plaintext` on success | Seal copies before awaiting. Open fills a private array and returns it as `plaintext` on success |

The seed can live as long as the key. Printed secret keys hide the seed.
The other keys can remain in provider state or runtime allocations after
their last use. A rejected promise does not stop the other wraps already
in flight. The C reader uses short-lived working buffers and reports only
a digest and length on success. Even a digest can identify familiar content.

## At the boundary

- Go's `fmt` hides the content of `Opened`. Its JSON and XML omit
  `Plaintext`. Read the field explicitly. Reflection can still see it.
- Python hides plaintext in the result's representation. Converting the
  dataclass to a dictionary still includes it. For expected library refusals
  while parsing keys or policies, constructing secret keys or sealing, the
  public wrapper reports the kind and message outside the inner handler.
  A logger that collects locals can still see caller arguments, CLI frames
  and unexpected exceptions. Disable that option.
- TypeScript keeps the bytes behind a non-enumerable getter. Ordinary
  inspection, JSON and object spread omit them. Reading the property or
  asking a debugger to run hidden getters can show the bytes.
- The commands hold input, output and exported key text while writing.
  See [what can remain on disk](output.md). The Go service keeps configured
  keys across requests. It reads and returns whole bodies. Do not log them.

`TestOpenedPrintsNoPlaintext`, Python's `test_diagnostics` and
`test_keys.Secrets`, and TypeScript's `secrets.test.ts` check these
common display paths. They cannot test what an arbitrary debugger reads.
