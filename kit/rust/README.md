# hybrid-file-crypto for Rust

Encrypt and optionally sign files for one or more recipients. Your program
supplies a policy that says which suites each purpose allows and whether a
signature is required. The library contains no unsafe code of its own.

**Draft format. Reviewed by its authors only, not by an outside cryptographer.**
Files made with version 0 may not open with a later version.

The bytes are defined in the [specification]. The same package exists for Go,
Python and TypeScript, and each one opens what the others write.

The cryptography comes from the [RustCrypto] and [dalek] crates and from
[`hpke`]. Read their notes before you rely on them. `ml-dsa`, `ml-kem`,
`x-wing` and `p384` say that nobody has audited them independently.

## Install

Use Rust 1.89 or later. The crate is not on crates.io yet. In your application,
run

```sh
cargo add hybrid-file-crypto --git https://github.com/husnain-ce/post-quantum-toolkit
```

To install the command, run

```sh
cargo install hybrid-file-crypto --git https://github.com/husnain-ce/post-quantum-toolkit
```

To try the command from a source checkout, run these lines in `kit/rust`. Keep
the same shell for the command examples.

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Example

```rust
use hybrid_file_crypto::{
    DecryptionKey, HYBRID_X25519, OpenOptions, Policy, SealOptions, SigningKey, open, seal,
};

fn main() -> hybrid_file_crypto::Result<()> {
    // The reader makes a decryption key and gives away the public half. The
    // writer does the same with a signing key.
    let reader = DecryptionKey::generate(HYBRID_X25519)?;
    let writer = SigningKey::generate(HYBRID_X25519)?;
    // Save policy.to_string() for later. Each call to new draws a fresh ID.
    let policy = Policy::new("archive", HYBRID_X25519, true)?;

    let mut file = seal(
        "the books of 2026",
        &SealOptions {
            recipients: &[reader.public()],
            signing_key: Some(&writer),
            ..SealOptions::new(&policy, "archive")
        },
    )?;

    let options = OpenOptions {
        trusted_signers: &[writer.public()],
        ..OpenOptions::new(&policy, "archive", &reader)
    };
    let opened = open(&file, &options)?;
    assert_eq!(opened.plaintext, b"the books of 2026");
    assert_eq!(opened.header.signer_id, Some(writer.public().id()));

    // One byte less, and nothing comes back at all.
    file.pop();
    let err = open(&file, &options).unwrap_err();
    assert_eq!(err.kind().as_str(), "failed");
    Ok(())
}
```

Load the saved text with `Policy::parse`. Keep the ID and increase the version
whenever the rules change. Supply the purpose your application expects.
`inspect` returns unverified claims, including the purpose and the signer.

For a policy with several purposes, ask `policy.requires_signature(purpose)`
before choosing keys. A signed purpose requires `signing_key` when sealing and
a matching public key in `trusted_signers` when opening. Leave both out for an
unsigned purpose. Supplying either there is a `bad-argument` error.

## The three suites

| Name | Key exchange | Signature |
| --- | --- | --- |
| `hybrid-x25519` | ML-KEM-768 with X25519 | ML-DSA-65 with Ed25519 |
| `hybrid-p384` | ML-KEM-1024 with P-384 | ML-DSA-87 with ECDSA P-384 |
| `pure-1024` | ML-KEM-1024 | ML-DSA-87 |

The first is the usual choice. A key belongs to one suite.

## The command

Start in an empty directory. `open` says who signed the file, or that nobody
did. The last command prints nothing if both files match.

```sh
printf '%s\n' 'the books of 2026' > books.txt
hfc keygen encryption --suite hybrid-x25519 --out reader
hfc keygen signing --suite hybrid-x25519 --out writer
hfc policy --purpose archive --suite hybrid-x25519 --signed --out policy.txt
hfc seal --policy policy.txt --purpose archive --to reader.pub --sign writer --in books.txt --out books.hfc
hfc open --policy policy.txt --purpose archive --key reader --trust writer.pub --in books.hfc --out copy.txt
hfc inspect books.hfc
hfc id reader.pub
cmp books.txt copy.txt
```

`keygen` writes the secret key to the file you name and the public key next to
it, with `.pub` at the end. `id` prints the ID of any key file, on one line.

Give key paths. Pasting a key can leave it in shell history.
You can repeat `--to` and `--trust`. Give other options once.

Use a private folder. On POSIX the command checks mode 0600 for all output
files. Windows files inherit the folder's access rules. Restrict the folder to
your account first. No command replaces an existing file.

**Wait for exit 0.** The command writes and syncs a temporary file in the
destination folder. A hard link publishes the complete file in one step.
Where a copy is needed, the command claims the name exclusively.
Readers can see a partial copy.

After a write error the command tries to remove its temporary files and
outputs, including both halves of a key pair. It checks file identities, but
names can still change during cleanup.

After Ctrl-C or SIGTERM the command removes what it has written and exits with
code 1. If the process is killed or the computer stops, look for files that
start with `.hfc-` and for one half of a key pair.
[They can contain secret keys or plaintext][output].

Exit code 0 is success, 1 a failure and 2 wrong use.

The commands `census`, `plan` and `serve` exist in Go only. They work with files
from every library.

## Errors

Every call returns `hybrid_file_crypto::Error`. Decide by `err.kind()`. The
message is for the person reading it.

| Kind | Meaning |
| --- | --- |
| `too-large` | The data is over the limit |
| `bad-file` | The bytes do not have the structure of a file |
| `not-allowed` | The policy, or your list of trusted signers, says no |
| `no-key` | The file was made for other keys |
| `failed` | A cryptographic operation failed. When opening a file, the error does not identify the check |
| `bad-key` | The text is not a valid key of the kind asked for |
| `bad-policy` | The text is not a valid policy |
| `bad-argument` | The call itself is wrong |

## Limits

- Whole files are held in memory. Set `max_plaintext` in bytes up to 4 GiB.
  `None` selects 256 MiB, and zero allows empty content only. Read up to
  `file_limit(limit)? + 1` bytes so you can detect oversized input.
- A file has 1 to 64 recipients. Their IDs, the purpose, the time and the size
  can be read by anyone.
- An unsigned file does not say who made it.
- The command uses the 256 MiB plaintext limit. Use the library for larger files.
  It reads up to 1 MiB per key or policy file. A policy must still fit in 65536
  bytes.
- A file can be replayed while the policy and trusted keys still accept it.
  Check a name or sequence number in the content if freshness matters.
- `Debug` hides the content of `OpenedFile` and every secret key. Only
  `secret_text()` returns a secret.
- Seeds, file keys and the text of secret keys are overwritten when they are
  dropped. The compiler and the libraries below may still leave copies in
  memory. The plaintext that `open` returns is yours to erase.
- The program stops if the system gives no random bytes while it encrypts a
  file key.
- On Windows the command tells files apart by their file number, which it reads
  through `winapi-util`. On a ReFS volume two files can have the same number.

## Checks

Run these in `kit/rust` of the checkout. They need no network once the packages
are in cargo's cache.

```sh
make check
```

They check the format of the code, run clippy and all tests, and build the
documentation. The tests read the shared files in `kit/vectors`.

[`break_rules.py`](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/rust/break_rules.py)
breaks one rule at a time in a copy and checks that a test notices.

## Credit and licence

Made by Husnain (github.com/husnain-ce) and Claude, the AI model by Anthropic.

You may use it under the [Apache License 2.0][apache] or the [MIT License][mit],
as you choose.

[specification]: https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/SPEC.md
[output]: https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/docs/output.md
[apache]: https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/rust/LICENSE-APACHE
[mit]: https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/rust/LICENSE-MIT
[RustCrypto]: https://github.com/RustCrypto
[dalek]: https://github.com/dalek-cryptography/curve25519-dalek
[`hpke`]: https://github.com/rozbb/rust-hpke
