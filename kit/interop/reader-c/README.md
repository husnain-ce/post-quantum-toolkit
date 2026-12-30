<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# C reader for version 0

Draft format. Reviewed by its authors only, not by an outside cryptographer.

This is an independent check of the [file specification](../../SPEC.md)
and its [public vectors](../../vectors/README.md). It reads all three suites.
It can report a plaintext length and digest. It has no command to write files
or return plaintext. See the [architecture](../../docs/architecture.md)
and [threat model](../../docs/threat-model.md).

## Build and check

Use a 64-bit POSIX host, a C11 compiler, GNU Make and OpenSSL 3.5 or later
with its headers. The reader uses POSIX file descriptors and `execlp`.
There is no native Windows build. See [systems](../../docs/systems.md) for
the tests run so far.

The Makefile asks `pkg-config` for the prefix and library directory of
`libcrypto`. On Homebrew it first looks under `openssl@3` if
`PKG_CONFIG_PATH` is unset. To choose a different installation, set
`PKG_CONFIG_PATH` to the directory holding its `libcrypto.pc`, or supply
`OPENSSL` and, if needed, `OPENSSL_LIBDIR` (default `$OPENSSL/lib`).
After moving the checkout or changing compilers, flags or OpenSSL, use
`make -B reader check`.

The vectors and tests use Python 3.10 or later and its standard library.
Set `PYTHON` in the environment if the command is not `python3`. The
generated tests need the neighbouring [agree](../agree/README.md) directory.

```sh
make
export VECTORS=../../vectors/vectors.json
make check
./reader vectors "$VECTORS"
```

If the vector file is elsewhere, set `VECTORS` to that file. A missing file
fails the check. The test build uses AddressSanitizer and UndefinedBehaviorSanitizer.
The vector runner prints each case name that disagrees, followed by the totals.
It runs the same C parser and open procedure as the command line. The JSON
adapter handles only public fixtures. Never give it private data.

### Solaris and illumos

These commands are for a local 64-bit GCC and a matching OpenSSL installed
under `/opt/openssl`. Adjust both paths for your installation. They have
not run on either system. The linker needs the library at build time and
the runtime loader must find the same one when you run the program.

```sh
export PATH=/usr/xpg4/bin:$PATH
export OPENSSL=/opt/openssl OPENSSL_LIBDIR=/opt/openssl/lib/amd64
export PYTHON=python3.12
gmake -B CC=gcc CFLAGS=-m64 LDFLAGS="-Wl,-R,$OPENSSL_LIBDIR" reader
ldd ./reader
./reader vectors ../../vectors/vectors.json
```

For GCC or Clang with the sanitizer runtimes, repeat the build with
`check` in place of `reader`. If those runtimes are missing, use
`check SAN=` and record that the sanitizers did not run. A compiler
with different warning options can build `reader` with `WARNINGS=` and
its own `CFLAGS`. The checks use the GCC or Clang options `-fsyntax-only`
and `-pedantic-errors`.

The normal build requests POSIX.1-2008 declarations and 64-bit file
offsets. `make check-posix` compiles every C source, including the tests,
with `_POSIX_C_SOURCE=200112L` and strict C11 diagnostics. This hides the
BSD functions on the Mac where we tested it. Earlier POSIX settings here
also hide `snprintf`, which the reader uses.

### Further checks

`make check` also checks that simulated 32-bit sizes and file offsets fail compilation.
It runs the generated tests with seed 16. Repeat those alone with
`make properties SEED=16`. They combine errors to check which one wins and
compare both the length and digest on success. See the
[specification table and test results](REVIEW.md).

`make allocations` needs OpenSSL 3 with custom memory functions enabled.
It counts outstanding OpenSSL blocks after cleanup in this test process only.
With OpenSSL 4.1.1 we saw the same nonzero count after one case and after
500 copies of that case. The counter alone cannot tell us why.

## Open a file

The first command assumes you have a file for the purpose `archive`, its
policy, a recipient's secret key and a signer's public key. For a complete
example using only the checkout, skip to the Python block below.

```sh
./reader open --in archive.hfc --policy policy.txt --purpose archive \
    --key recipient.txt --trust signer.txt --now 1800000000
```

Use regular files. Each key file contains one key as in section 3.4.
Repeat `--trust` for more signers. The default clock is the system time in
UTC seconds. `--max-plaintext BYTES` defaults to 256 MiB and accepts 0 through
4294967296. The file limit includes the overhead in section 9.

This example uses a signed two-record file and the public test keys. Run it
from this directory with `VECTORS` set as above.

```sh
python3 -I -B - "$VECTORS" <<'PY'
import base64, json, pathlib, subprocess, sys, tempfile

v = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
c = next(c for c in v["open_cases"] if c["id"] == "s2-signed-65537")
with tempfile.TemporaryDirectory(dir=".") as name:
    d = pathlib.Path(name)
    (d / "file").write_bytes(base64.b64decode(c["file"]))
    (d / "policy").write_text(v["policies"][c["policy"]], encoding="utf-8")
    (d / "key").write_text(v["keys"][c["key"]], encoding="utf-8")
    (d / "signer").write_text(v["keys"][c["signers"][0]], encoding="utf-8")
    subprocess.run(["./reader", "open", "--in", d / "file", "--policy", d / "policy",
                    "--purpose", c["purpose"], "--key", d / "key", "--trust", d / "signer",
                    "--now", str(c["now"])], check=True)
PY
```

```text
ok 65537 0b841fc22f928616f68db29efe57383a4344863f25ffef105e2683a4f351410d
```

Success prints `ok`, the decimal length and the lowercase SHA-256 digest.
A rejected file prints a single kind. Exit status 0 means success, 1 means
failure or disagreement and 2 indicates wrong use or an incomplete batch.

| Kind | Meaning |
| --- | --- |
| `too-large` | The file or plaintext exceeds the limit. |
| `bad-file` | The structure breaks section 7. |
| `not-allowed` | Check the purpose, policy, clock and trusted keys. |
| `no-key` | The decryption key has no matching recipient entry in this suite. |
| `failed` | Authentication or decryption failed. |
| `bad-key` | Check the key text and its intended use. |
| `bad-policy` | Check the policy text against section 4. |
| `bad-argument` | Check the input paths and numeric arguments. |

## Reading choices

The reader keeps the whole encrypted file so it can verify the signature
before importing the decryption key. Keeping the entire plaintext would make
the final hash a single call, but would also need a second file-sized buffer.
Instead, each authenticated record updates a private hash state. The reader
clears the record and prints nothing until the last tag passes.

The ephemeral X25519 half is a public key in Appendix A, so the reader
applies section 3.2 to its encoding at step 6. It examines only the chosen
recipient's encapsulation. OpenSSL imports the ML-KEM public key and checks
its coefficients. The vector checks include both 3328 and 3329.

Licensed under [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).

This reader was written on purpose by a different AI model from the one that wrote
the three libraries: GPT-6.3 Astra by OpenAI. It worked from the specification and
did not see the libraries. Husnain (github.com/husnain-ce) and Claude, the AI model
by Anthropic, reviewed it.
