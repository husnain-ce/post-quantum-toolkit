# hybrid-file-crypto for Python

Encrypt files for one or more recipients and sign them if the policy requires
it. Two suites combine post-quantum and classical algorithms. The third uses
ML-KEM-1024 and, for signed files, ML-DSA-87. Your program supplies the policy.

**Draft format. Reviewed by its authors only, not by an outside cryptographer.**
Files made with version 0 may not open with a later version.

The same format has libraries in Go and TypeScript. Python uses
[`cryptography`](https://cryptography.io) for HPKE, signatures, HKDF and
AES-GCM. It also uses the standard library for hashes, HMAC and random bytes.

## Install

Use Python 3.11 or later with `cryptography` 49 or later. The package is not on
PyPI yet. In a virtual environment, install it from the source.

    python -m pip install "git+https://github.com/husnain-ce/post-quantum-toolkit#subdirectory=kit/python"

To try a checkout without installing it, start in `kit/python` and run these
commands in a POSIX shell. Use the name of your Python 3.11 or later in the first.

    python3 -m venv ~/hfc-env && . ~/hfc-env/bin/activate
    python -m pip install 'cryptography>=49'
    export PYTHONPATH="$PWD/src"
    python examples/archive.py

## Example

This is [`examples/archive.py`](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/python/examples/archive.py).

```python
import hybrid_file_crypto as hfc

SUITE = "hybrid-x25519"

# Each person makes their own secret key once and gives away the public half.
bob = hfc.DecryptionKey.generate(SUITE)
ann = hfc.SigningKey.generate(SUITE)
bob_public = hfc.EncryptionKey.parse(bob.public.to_text())
ann_public = hfc.VerificationKey.parse(ann.public.to_text())

# Both programs hold the same policy. Keep it in a file, as policy.to_text().
policy = hfc.Policy.new(hfc.Purpose("archive", write=SUITE, read=(SUITE,), signed=True))

sealed = hfc.seal(
    b"the minutes of the meeting",
    policy=policy,
    purpose="archive",
    recipients=[bob_public],
    signing_key=ann,
)

opened = hfc.open(
    sealed,
    policy=policy,
    purpose="archive",
    key=bob,
    trusted_signers=[ann_public],
)
print(opened.plaintext.decode(), "/ signed by Ann:", opened.signer == ann_public)

# One changed byte, and nothing comes back at all.
damaged = sealed[:-1] + bytes([sealed[-1] ^ 1])
try:
    hfc.open(damaged, policy=policy, purpose="archive", key=bob, trusted_signers=[ann_public])
except hfc.HybridFileError as error:
    print(error.kind, "/", error)
```

The example prints the following output.

```text
the minutes of the meeting / signed by Ann: True
failed / The file was changed or damaged, or it was not made correctly. Ask the sender for a fresh copy.
```

`opened` also has the suite, purpose, time, policy version and recipient IDs.
`hfc.inspect(sealed)` reads the header without a key. It returns an
`UnverifiedHeader`. Supply the purpose and trusted keys from your application.
Anyone can write a header.

Pass bytes, a bytearray or a memoryview as input. Encode text first. The key
iterables are consumed once per call. Use a list or tuple to reuse the same
recipients or signers. Pass `trusted_signers` only for signed purposes.

## Keys and policies

- `DecryptionKey.generate(suite)` and `SigningKey.generate(suite)` make keys.
  `key.public` is the half to give away. `parse` reads the text of a key file.
- A secret key shows its ID when it is printed or logged, never its seed, and it
  refuses to be pickled. Only `key.secret_text()` returns the secret. Store that
  text where nobody else can read it.
- `Policy.parse(text)` reads a policy and `policy.to_text()` writes one. Raise
  the version with every change and keep the ID. Read policy and key files as
  bytes so Python preserves the line endings. Compare public key IDs over a
  separate trusted channel. The command `id FILE` shows one.
- The suites are `hybrid-x25519` (the usual choice), `hybrid-p384` and
  `pure-1024`.

## Command line

Start in an empty directory, in the same shell if you use a checkout. The first
command creates the input file.

    echo "the minutes of the meeting" > minutes.txt
    python -m hybrid_file_crypto keygen encryption --suite hybrid-x25519 --out bob
    python -m hybrid_file_crypto keygen signing --suite hybrid-x25519 --out ann
    python -m hybrid_file_crypto policy --purpose archive --suite hybrid-x25519 --signed --out policy.txt
    python -m hybrid_file_crypto seal --policy policy.txt --purpose archive --to bob.pub --sign ann --in minutes.txt --out minutes.hfc
    python -m hybrid_file_crypto open --policy policy.txt --purpose archive --key bob --trust ann.pub --in minutes.hfc --out minutes.copy
    python -m hybrid_file_crypto inspect minutes.hfc

`keygen` writes the secret key to `bob` and the public one to `bob.pub`.

Give key paths. Pasting a key can leave it in shell history.
Only `--to` and `--trust` take multiple values. Give other options once.

Use a private folder. On POSIX the command checks mode 0600 for
secret keys and plaintext. Windows files inherit the folder's access rules.
Restrict the folder to your account first. No command replaces an existing file.

**Wait for exit 0.** The command writes and syncs a temporary file in the
destination folder. A hard link publishes the complete file in one step.
On Windows it uses a rename that refuses an existing name.
Where a copy is needed, the command claims the name exclusively.
Readers can see a partial copy.

On a write error, SIGINT or SIGTERM, the command tries to remove its
temporary files and outputs, including both halves of a key pair. It checks
file identities, but names can still change during cleanup. A failed cleanup,
SIGKILL or power loss can leave a temporary file, a partial copy or one
key file. [Check for leftovers](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/docs/output.md).
They can contain secret keys or plaintext.

The exit code is 0 for success, 1 for a failure and
2 for wrong use.

## Errors

Catch `HybridFileError` for input and policy errors. Check its `kind` to decide
how to handle the refusal.

| Kind | Meaning |
| --- | --- |
| `too-large` | The data is over the limit |
| `bad-file` | The file structure is invalid. A cut file whose structure still parses may give `failed` instead |
| `not-allowed` | The policy or the list of trusted signers does not accept it |
| `no-key` | The file was not made for this key |
| `failed` | A signature, tag or decryption failed. When sealing, a recipient's key could not be used safely |
| `bad-key` | The text or the bytes are not a valid key |
| `bad-policy` | The policy breaks a rule |
| `bad-argument` | The call itself is wrong, for example trusted signers for a purpose that the policy leaves unsigned |

`SelfTestError` means that the installed `cryptography` package handles ML-DSA
contexts wrongly, and nothing is signed or verified. Catch
`hybrid_file_crypto.UnsupportedAlgorithm` if a required algorithm is unavailable.
This is the same exception as `cryptography.exceptions.UnsupportedAlgorithm`.

## Limits

- A file is read into memory as a whole. Opening returns the content only
  after all checks pass. Allow memory for both the input and output, plus a
  snapshot for mutable buffers. `seal` and `open` default to 256 MiB of
  plaintext. Set `max_plaintext` in bytes from 0 through 4 GiB.
  Zero permits only empty plaintext. Omit the option to use the default.
  Read at most `file_limit(limit) + 1` bytes to detect an oversized file.
- A file has 1 to 64 recipients.
- The IDs of recipients and signer, the purpose, the time and the size can be
  read by anyone.
- Anyone with an encryption key can make an unsigned file. A signature
  identifies a trusted signer but cannot prove freshness or the time of
  creation. Check a name or sequence number in the content if that matters.
- A decryption key can decrypt earlier files made for it. Opening still requires
  an accepting policy and, for signed files, a trusted signer. A successful open
  checks only your recipient entry. Other recipients may be unable to open it.
- The command uses the 256 MiB plaintext limit. Use the library for larger files.
  The command reads up to 1 MiB per key or policy file. A policy must still fit
  in 65536 bytes. The reader stops at the first excess byte.
- Printing `OpenedFile` hides the plaintext. Converting it to a dictionary
  includes the bytes. Tracebacks with local variables can expose the caller's
  arguments. Keep both out of logs.
- Python cannot erase secrets from memory.

The [specification](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/SPEC.md)
defines every byte and says what a file does and does not prove. The
[architecture](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/kit/docs/architecture.md)
explains the modules.

## Work on it

Run `make check` in `kit/python` with Ruff, mypy and uv on PATH. The default
interpreter is `python3.12`. Set `PYTHON` to another supported interpreter if
needed. The offline wheel build needs setuptools 77.0.3 or later available to uv.
The check runs lint, formatting, type checks, tests and the example from the
wheel. Tests read `kit/vectors/vectors.json` unless you set `HFC_VECTORS`.

## Licence and credit

Free software under the AGPL, version 3. For closed products there is
a [paid licence](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/LICENSING.md).
Made by Husnain
([github.com/husnain-ce](https://github.com/husnain-ce)) and Claude, the AI model
by Anthropic.
