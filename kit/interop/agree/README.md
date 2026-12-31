<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Five readers, one answer

Draft format. Reviewed by its authors only, not by an outside cryptographer.

This local test compares Go, Python, TypeScript, Rust and the C reader against the
[specification](../../SPEC.md). See the [architecture](../../docs/architecture.md)
and [vector format](../../vectors/README.md). Use only public test fixtures.
Case output can contain complete key texts.

## Run

On macOS we used Python 3.12 with `cryptography>=49`, Go 1.27.5, Node
24.11.1, Rust 1.97.1 and a C11 compiler. The C driver built and ran with OpenSSL 3.6.4
and 4.1.1. The generator uses the Python standard library. The Python
driver imports the local kit without installing it. Set `GO`, `NODE`, `CARGO`, `CC` or
`OPENSSL` to override the tools or OpenSSL prefix. Cargo builds the Rust driver in `kit/rust/target`,
offline, from packages already in its cache. The other drivers use a temporary
directory here. All communicate over pipes. They open no listening sockets.

From this directory, set `HFC_VECTORS` to the public vectors file if it differs
from `../../vectors/vectors.json`. Use the same file for generation and replay.
The two sets can have different keys under identical names. Replay checks
the digest of the named key set before comparing any file.

Use an unused path for `run.jsonl`. Standard output contains only disagreements,
so a clean run would leave an empty file if redirected.

```sh
python3.12 -B agree.py --seed 8 --record run.jsonl
python3.12 -B agree.py --replay run.jsonl
python3.12 -B -m unittest -v
```

By default the test attempts one pass with a 58-second timer that includes
compilation, except the first build of the Rust packages. Use `--minutes 5` for repeated passes. Leave out `--seed` to draw
one. The seed printed on stderr reproduces the choices of keys, texts,
plaintexts, calls and edits. Timed runs may finish at different points.

Writers always draw fresh randomness. Use `--record run.jsonl` on a generation
run to save every exact input and ruling, then `--replay run.jsonl` for the
same ciphertexts. Recording requires an unused path and can use tens of MiB
per pass. Replay runs to the end of its input.

Exit 0 means every answer matched. Exit 1 means at least one disagreement.
Exit 2 means an incomplete check, including an empty replay, build failure,
missing fixture or timeout. Stderr names each disagreement, the deciding
section, expected answer and every reader giving a different one. Stdout
contains one JSON object per reduced example. Add its case to the matching
array of the vectors and merge its named policy into `policies` if present.
The extra `section` and `keys_sha256` fields are for the report and replay.

## What it found

The first run on 30 December 2026 had 1,240 cases and 33 disagreements.
We fixed the two rules below. The count includes three cases with a zero limit.

| Rule | What was wrong |
| --- | --- |
| Section 7, step 0: no trusted keys where the policy says `signed=no` | The Go library opened the file, or gave another error first |
| Section 3.2, rule 3: one spelling for each X25519 key | The Go, Python and TypeScript libraries opened a file with a second spelling. The C reader refused it |

There was no Rust library yet. The other three cases used a limit of zero. It means the default in Go and
no content at all elsewhere, so the generator no longer uses it.

## What decides a case

The four writers each seal signed and unsigned files in all three suites.
The test knows the original plaintext length and SHA-256 digest. It derives
field positions from the writer arguments and §2 and §5. Each edit has a ruling
from the first applicable step of §7. Key checks also compare the kind, suite,
ID and public half against the fixture. Agreement among readers cannot change
a ruling.

All five readers could mistake the current write suite for the only suite
still readable. For every writer, suite and signing mode we keep a version
3 file fixed and change the caller's policy. Version 4 changes the write
suite. The file still opens at and above the minimum version until the
read list drops its suite or the minimum rises past 3. Neighbouring purposes
have different rules. We also move the trusted signer through a list of
three keys and check the result without it.

Each program stays loaded for a run. The C driver enables line buffering for
the reader's existing batch protocol. Per-case command lines would exercise
the CLI too, at the cost of thousands of runtime starts. This test covers the
public library calls. The separate [exchange test](../exchange.py) covers CLIs.

The report counts §7 step 0 and §7 step 6 X25519 cases separately. The latter
need both supplied `s1-enc-x25519-*` regression cases to isolate the encoding
check. A byte edit alone also changes the authenticated header. A warning
identifies older fixture sets without those cases.

For each combination of section, operation, expected kind and wrong readers
with their observed kinds, the test keeps the smallest serialized example.
It tries deleting text chunks, simplifying calls and policies, and shortening
files at structural boundaries. A change must preserve the ruling and reproduce
the same disagreement. Reduction gets up to two seconds per group within the
run budget. This is a local reduction, with no guarantee of a global minimum.
The largest generated plaintext is 131073 bytes. Its third record holds
one byte. The test passes a 4 GiB limit without allocating a 4 GiB file.

`test_readers.Readers.test_one_wrong_driver_is_found_and_reduced` substitutes
a Python driver that gives one wrong answer in a batch of three. The test
requires exit status 1 from the comparison, the right driver and rule, and
a two-space witness that all five ordinary drivers reject.

Licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).

This comparison was written by GPT-6.3 Astra, the AI model by OpenAI, for the
project of Husnain (github.com/husnain-ce) and Claude, the AI model by Anthropic.
