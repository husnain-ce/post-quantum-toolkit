# hybrid-file-crypto for TypeScript

Encrypt files for one or more recipients and sign them if the policy requires
it. Two suites combine post-quantum and classical algorithms. The third uses
ML-KEM-1024 and, for signed files, ML-DSA-87. Your program supplies the policy.

**Status: Draft format. Reviewed by its authors only, not by an outside
cryptographer.** The bytes may still change. Do not make it the only protection of
data you cannot afford to lose or expose.

The same format exists for Go and Python, and each library opens what the others
write.

## Install

To build and add the package from source, start in your project directory.
These commands use Git, Node.js 24.8 or later, npm, pnpm and make.

    git clone https://github.com/husnain-ce/post-quantum-toolkit
    make -C post-quantum-toolkit/kit/typescript build
    npm install ./post-quantum-toolkit/kit/typescript

If you already have a checkout, skip the first line and use its path in the
other two. The build downloads the compiler the first time.

The build uses Node even if you plan to run the example with Bun.

Run the library on Node.js 24.8 or later, or Bun 1.4.2 or later. It uses the runtime's
ML-KEM and ML-DSA and has no runtime dependencies. On first use it checks these
operations, including signature contexts, and throws `UnsupportedRuntimeError`
if they fail. Browsers and Deno are unsupported.

## Example

Save this as `example.mjs` in your project. Run `node example.mjs` or `bun example.mjs`.

```js
import {
  HybridFileError,
  generateDecryptionKey,
  generateSigningKey,
  newPolicy,
  open,
  parsePolicy,
  seal,
} from "hybrid-file-crypto";

// Keep these keys and this policy for later files. Only exportSecretText() gives you the seed.
const alice = await generateDecryptionKey("hybrid-x25519");
const office = await generateSigningKey("hybrid-x25519");
const policyText = newPolicy([{ name: "payroll", suite: "hybrid-x25519", signed: true }]).toString();

// The writer needs the public key of each recipient and its own signing key.
const policy = parsePolicy(policyText);
const file = await seal(new TextEncoder().encode("42 salaries"), {
  policy,
  purpose: "payroll",
  recipients: [alice.publicKey],
  signingKey: office,
});

// The reader names the purpose it expects and the signers it trusts.
const { plaintext, header } = await open(file, {
  policy,
  purpose: "payroll",
  key: alice,
  trustedSigners: [office.publicKey],
});
console.log(new TextDecoder().decode(plaintext), header.signerId === office.id);

// A changed file gives an error and no content.
file[file.length - 1] ^= 1;
try {
  await open(file, { policy, purpose: "payroll", key: alice, trustedSigners: [office.publicKey] });
} catch (error) {
  if (!(error instanceof HybridFileError)) throw error;
  console.log(error.kind);
}
```

The example prints two lines.

```text
42 salaries true
failed
```

`parseDecryptionKey`, `parseSigningKey`, `parseEncryptionKey` and
`parseVerificationKey` read keys back from text or from the bytes of a key file.
`inspect(file)` returns the header without a key and marks it `verified: false`.
Only `open` returns a verified header. An unsigned file can come from anyone with
the encryption key. The time, purpose, policy and key IDs are public in both cases.

## Command line

From the project containing `example.mjs`, use the local command that npm installed.
With Bun, put `bun` before each command.

    ./node_modules/.bin/hfc keygen encryption --suite hybrid-x25519 --out alice
    ./node_modules/.bin/hfc policy --purpose archive --suite hybrid-x25519 --out policy.txt
    ./node_modules/.bin/hfc seal --policy policy.txt --purpose archive --to alice.pub --in example.mjs --out example.hfc
    ./node_modules/.bin/hfc open --policy policy.txt --purpose archive --key alice --in example.hfc --out copy.mjs
    ./node_modules/.bin/hfc inspect example.hfc

`keygen` writes the secret key to `alice` and the public key to `alice.pub`.

Give key paths. Pasting a key can leave it in shell history.
Only `--to` and `--trust` take multiple values. Give other options once.

Use a private folder. On POSIX the command checks mode 0600 for
secret keys and plaintext. Windows files inherit the folder's access rules.
Restrict the folder to your account first. No command replaces an existing file.

**Wait for exit 0.** The command writes and syncs a temporary file in the
destination folder. A hard link publishes the complete file in one step.
Where a copy is needed, the command claims the name exclusively.
Readers can see a partial copy.

On a write error, SIGINT or SIGTERM, the command tries to remove its
temporary files and outputs, including both halves of a key pair. It checks
file identities, but names can still change during cleanup. A failed cleanup,
SIGKILL or power loss can leave a temporary file, a partial copy or one
key file. [Check for leftovers](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/docs/output.md).
They can contain secret keys or plaintext.

For signed files, make a key with `keygen signing`, write the policy
with `--signed`, and add `--sign KEY` when sealing and `--trust PUB` when opening. Naming trusted
signers for a purpose with `signed=no` is an error, because nothing would be checked.
The exit code is 0 for success, 1 for a failure and 2 for wrong use.

## Suites

| Name | Key exchange | Signature |
| --- | --- | --- |
| `hybrid-x25519`, the usual choice | ML-KEM-768 with X25519 | ML-DSA-65 with Ed25519 |
| `hybrid-p384` | ML-KEM-1024 with P-384 | ML-DSA-87 with ECDSA P-384 |
| `pure-1024` | ML-KEM-1024 | ML-DSA-87 |

The content is always encrypted with AES-256-GCM.

## Errors

Use `HybridFileError.kind` to decide how to handle a failure.

| Kind | Meaning |
| --- | --- |
| `too-large` | The input is over the limit. Raise `maxPlaintext` if that size is expected. |
| `bad-file` | The bytes do not follow the format. |
| `not-allowed` | The policy or the list of trusted signers says no. |
| `no-key` | The file was not made for this decryption key. |
| `failed` | A cryptographic check failed. The error never says which one. |
| `bad-key`, `bad-policy`, `bad-argument` | Something that the program passed in is wrong. |

## Limits

- `seal` and `open` limit plaintext to 256 MiB by default. Set `maxPlaintext` in
  the options to a whole number of bytes from 0 to 4 GiB.
  Zero permits only empty plaintext. Omit the option to use the default.
  Read at most `fileLimit(limit) + 1` bytes to detect an oversized file.
  Files are held in memory. Plan for about six times the size of the file
  ([measured](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/measure/README.md)).
- Pass `now` to `seal` or `open` only to supply your own clock, in whole UTC seconds
  since 1970. Omit optional values or pass `undefined`. A value of `null` is invalid.
- Content encryption runs on the calling thread and can block the event
  loop. On the measured laptop a signed 64 MiB seal for one `hybrid-x25519`
  reader took 98 ms at the median. That measures the whole call. Use a
  worker for large files on a server.
- Read `result.plaintext` explicitly. It is non-enumerable. Ordinary
  inspection, JSON and object spread omit it. A debugger can still
  read the getter. Keep the bytes out of logs.
- JavaScript cannot reliably erase secrets from memory.
- Secret key objects hide their seed from `console.log`, `JSON.stringify` and string
  templates. Someone who can run code in your process can still get it.
- Node 24 prints an `ExperimentalWarning` the first time it uses ML-KEM and ML-DSA. We
  leave the warning visible, because it is true.
- The command uses the 256 MiB plaintext limit. Use the library for larger files.
  The command reads up to 1 MiB per key or policy file. A policy must still fit
  in 65536 bytes. The reader stops at the first excess byte.
- A file can be replayed while the policy and trusted keys still accept it.
  Check a name or sequence number in the content if freshness matters.

The [threat model](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/docs/threat-model.md)
has the full list.

## How it is built

The [specification](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/SPEC.md)
defines every byte, and the
[architecture](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/docs/architecture.md)
shows the modules and why their borders are where they are. All cryptography comes
from the runtime. Neither Node 24.8 nor Bun 1.4.2 has HPKE with these key exchanges,
so `src/suites` puts it together from the runtime's own ML-KEM, X25519, P-384, SHA-3
and HMAC, as appendix A of the specification describes.

To work on it, run `pnpm install` and then `make check` with Node 24 and Bun on
your PATH. The tests need `../vectors/vectors.json` or a path in `HFC_VECTORS`.
To check the tarball without installing it, use `make check PACKAGE_FLAGS=--unpacked`.

## Credit and licence

Made by Husnain ([github.com/husnain-ce](https://github.com/husnain-ce)) and Claude,
the AI model by Anthropic.

Licensed under either of the Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT licence ([LICENSE-MIT](LICENSE-MIT)), at
your option. Unless you say otherwise, any contribution that you submit for inclusion
is licensed under both, without any additional terms.
