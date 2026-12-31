# hybrid-file-crypto

Encrypt files for one or more recipients with post-quantum keys. Sign them
when the policy requires it. There is a library and a command for Go, Python, TypeScript
and Rust, and a file written by one opens in the others.

**The format is a draft. It has been reviewed by its authors only, not by an
outside cryptographer.** Do not make it the only protection of data you cannot
afford to lose or expose.

![Eighteen seconds. A file is sealed step by step with ML-KEM-768, X25519, HPKE, HMAC, AES-256-GCM and two signatures. It is opened again, and then refused after one byte changed](docs/boards/simulation.gif)

The sizes come from a real run. [Read the steps](docs/boards/README.md#what-the-simulation-shows),
or start with a [film of 55 seconds](docs/video/README.md) that needs no knowledge of
cryptography. [Inside one file](docs/inside/README.md) explains the algorithms in 111 seconds,
and [another simulation](docs/film/README.md) shows a real file byte by byte.

## How it works

- **Policy.** Your program names the purpose and supplies the policy.
  It sets the write suite, allowed read suites and signing rule for each
  purpose. A file cannot weaken those rules.
- **Hybrid keys.** You choose a suite explicitly. The recommended suite
  combines ML-KEM and X25519. It aims to
  keep content secret if either exchange holds. For signed files in this
  suite, both ML-DSA and Ed25519 must verify.
- **Opening.** The library checks the whole file before returning any plaintext.
- **Cryptography.** The libraries use Go's standard library, OpenSSL through
  Python's `cryptography`, the Node or Bun runtime, and published Rust crates. TypeScript builds HPKE
  from runtime primitives as described in [Appendix A](SPEC.md#appendix-a-hpke-where-a-runtime-lacks-it).
- **Compatibility.** Each library opens files from all four writers.
  A fifth program, in C, only reads. All five readers run against real
  files for each suite and all 52,428 rows in the [model](interop/model/README.md)
  at positive limits. An explicit zero selects the default in Go and permits
  only empty plaintext in the other four readers.

## Choose your language

See [systems and processors](docs/systems.md) for the tests run on each
platform and the steps for Solaris and illumos.

| | Needs | Start here |
| --- | --- | --- |
| Go | Go 1.27 | [go/README.md](go/README.md) |
| Python | Python 3.11 or later and `cryptography` 49 or later | [python/README.md](python/README.md) |
| TypeScript | Node.js 24.8 or later, or Bun 1.4.2 | [typescript/README.md](typescript/README.md) |
| Rust | Rust 1.89 or later | [rust/README.md](rust/README.md) |
| Anything else on macOS or Linux | The Go program `hfc serve` | [docs/service.md](docs/service.md) |

Use `hfc` in Go, TypeScript and Rust or `python -m hybrid_file_crypto` in Python.
Each command creates keys and policies, seals and opens files, and inspects headers.

## How it is built

[![The library is one package. Its api module calls envelope, policy and keys. Only the suites module calls cryptography](docs/boards/architecture.png)](docs/architecture.md)

Each library is one package with strict borders inside. The local service is a
separate program for software that cannot use a library.

## The three suites

| Name | Key exchange | Signature | Choose it |
| --- | --- | --- | --- |
| `hybrid-x25519` | ML-KEM-768 with X25519 | ML-DSA-65 with Ed25519 | Unless you have a reason not to |
| `hybrid-p384` | ML-KEM-1024 with P-384 | ML-DSA-87 with ECDSA P-384 | If your rules ask for P-384 |
| `pure-1024` | ML-KEM-1024 | ML-DSA-87 | If your rules forbid the older algorithms |

All three suites encrypt content with AES-256-GCM. The commands limit
plaintext to 256 MiB. Library callers can raise that limit to 4 GiB if
the runtime and available memory allow it.

## When something else is better

- To send a file to a friend, use [age](https://age-encryption.org). It is mature
  and small, its new keys are post-quantum by default, and it streams files of any size.
- To encrypt and sign in a format that others already read, use OpenPGP with
  [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html), for example with Sequoia or OpenPGP.js.
- To protect a connection, use TLS 1.3 with a hybrid key exchange.
- For files larger than memory, or for reading a part of a file, use a streaming
  format. This one reads the whole file before it returns anything.

## Read more

| Page | Answers |
| --- | --- |
| [Algorithms and structure](docs/algorithms/README.md) | What does each algorithm do, and why is it there? |
| [Specification](SPEC.md) | What is every byte, and which check comes first? |
| [Rules and tests](docs/rules-and-tests.md) | Which tests check each rule? |
| [Output files](docs/output.md) | What can be left on disk after a failed write? |
| [Secret data](docs/secrets.md) | What could a log or debugger show? |
| [Comparison](../COMPARISON.md) | How does it differ from other projects? |
| [Architecture](docs/architecture.md) | How is the code cut up, and why? |
| [Threat model](docs/threat-model.md) | What does it protect, and what not? |
| [Three examples](examples/README.md) | What does a real use look like? |
| [Size, time and memory](measure/README.md) | What does it cost, also next to age, rage and OpenSSL? |
| [Census and plan](docs/census.md) | Which files still use an old key, and which first? |
| [For reviewers](docs/reviewers.md) | Where would a mistake hurt most? |
| [Test vectors](vectors/README.md) | Is my own implementation right? |
| [Hard cases](interop/wycheproof/README.md) | Does the cryptography underneath survive 3,650 public test cases? |
| [Language comparison](vectors/PARITY.md) | Do the calls, defaults, errors and commands correspond? |

## Change a policy

Every new policy gets a random ID, and a file opens only under the ID it was made
with. So do not run `hfc policy` again for files you already have. Edit the text file:

1. Keep the `id` line.
2. Raise `version` by one.
3. Change the `purpose` line, or add another one. For example, `write=hybrid-p384
   read=hybrid-p384,hybrid-x25519` writes the new suite and still reads the old files.

Give the new file to everybody who writes or reads. If a file is refused because it was
made under another policy, compare the `id` line with what `hfc inspect` shows.
[Section 4](SPEC.md#4-policy) of the specification explains every field.

## Run the checks

From the folder `kit`:

```sh
make check PYTHON=python3.12
```

Name a Python that has `cryptography` 49 or later. If the TypeScript dependencies
are missing or out of date, pnpm installs them and may need the network.

This tests the four libraries, file exchange, command limits, the film's
example, the simulation controls and the worked examples. It needs all four
languages, a C compiler for Go's race tests, pnpm and Bun.

Run individual parts with `make go`, `make python`, `make typescript`,
`make rust`, `make exchange`, `make film-check` or `make examples`. Use `make runtimes` to
check Python and Node first. The extra checks `make reader agree model`
need the [C reader's tools](interop/reader-c/README.md). `make portable`
compiles the Go tests for other systems without running them.

## Credit and licence

Made by [Husnain](https://github.com/husnain-ce) and Claude, the AI model by
Anthropic. It is free software under the [AGPL, version 3](LICENSE).
For closed products there is a [paid licence](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/LICENSING.md).
