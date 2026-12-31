# Post-quantum file encryption, and a test lab for scanners

A file encrypted with older public-key methods can be copied today and read once a
large quantum computer exists. This
repository has two open-source tools for developers and security teams who are moving to
post-quantum cryptography.

| | What it does |
| --- | --- |
| **[hybrid-file-crypto](kit/README.md)** | Encrypts and signs files with ML-KEM, X25519, ML-DSA and Ed25519. A library and a command for Go, Python, TypeScript and Rust. A file written by one opens in the others |
| **[pqplay](pqplay/README.md)** | Runs 147 scenarios on local TLS, SMTP, SSH and DNS servers with known answers. It shows whether the answers of a scanner such as testssl.sh or Nmap are right, wrong or missing, or claim more than anybody outside can know |

Version 0.1. The file format is a draft that only its authors have reviewed, and both tools are
tested on [Linux, macOS and Windows](kit/docs/systems.md). If you only want to send somebody an encrypted file, use
[age](https://github.com/FiloSottile/age). [How this compares with other projects](COMPARISON.md)
says what is different here and where others are ahead.

| You are | Start with |
| --- | --- |
| A developer | [Encrypt a file](#encrypt-a-file) in one minute, then the library for [Go](kit/go/README.md), [Python](kit/python/README.md), [TypeScript](kit/typescript/README.md) or [Rust](kit/rust/README.md) |
| A CISO or a security team | [For security teams](docs/security-teams.md): what it protects, what it does not, and what to do about a lost or stolen key |
| A CTO or an architect | [Should we use this?](docs/decision.md) The decision, the risks and a pilot of one week |
| A cryptographer | [What to look at first](kit/docs/reviewers.md) |

## Encrypt a file

![A brown paper parcel is tied with a red and a blue cord. Scissors cut the red one, then the blue one on a second parcel. Both parcels stay shut](kit/docs/video/tied-twice.gif)

The red cord stands for X25519, the blue one for ML-KEM-768. This is part of a
[film of 55 seconds](kit/docs/video/tied-twice.mp4), and [this page](kit/docs/video/README.md) says what
the picture simplifies. For the algorithms, watch
[Inside one file](kit/docs/inside/inside-one-file.mp4) or read the
[guide](kit/docs/algorithms/README.md).

Start at the repository root. Use Go 1.27 or later and a POSIX shell
with `mktemp` and `cmp`. This example builds the local command,
works in a temporary folder and compares the opened file with the original.

```sh
(
  set -e
  work=$(mktemp -d)
  go -C kit/go build -o "$work/hfc" ./cmd/hfc
  cd "$work"
  echo "Annual report" > report.txt

  ./hfc keygen encryption --suite hybrid-x25519 --out team.key
  ./hfc policy --purpose archive --suite hybrid-x25519 --out policy.txt
  ./hfc seal --policy policy.txt --purpose archive --to team.key.pub --in report.txt --out report.hfc
  ./hfc open --policy policy.txt --purpose archive --key team.key --in report.hfc --out copy.txt
  cmp report.txt copy.txt
  echo "Files match in $work"
)
```

The policy names what a file is for (`archive`) and which suite, or set of algorithms,
may be used for it. A file opens only for the same policy and purpose.

The example prints the name of its folder. The encrypted file there has no signature.
To open it later, save `report.hfc`, `team.key` and `policy.txt` outside
that temporary folder. Keep `team.key` private.

The same commands exist for [Python](kit/python/README.md),
[TypeScript](kit/typescript/README.md) and [Rust](kit/rust/README.md), each language has a library, and
[three worked examples](kit/examples/README.md) show it in use.

## How it works

![One file step by step. A random file key is wrapped with ML-KEM-768 and X25519, the header is tagged, each piece of 64 KiB is encrypted, and two signatures cover the whole file](kit/docs/boards/simulation.gif)

The simulation shows the real order of the steps and the real sizes. There is a
[page you can step through](kit/docs/boards/README.md) as well.

![A hand-drawn board of the architecture. Four libraries with the same layers stand on published cryptography, one written format joins them, and five readers check each other](kit/docs/boards/architecture.png)

Every library has the same layers and may call the cryptography in one place only. The
[architecture page](kit/docs/architecture.md) explains the reasons, and the drawing opens in
[Excalidraw](kit/docs/boards/architecture.excalidraw).

## Speed and memory next to others

![Time and memory of our four commands, age, rage and OpenSSL](kit/measure/compare.svg)

For a large file our Go and Rust commands take about as long as age, and far more memory, because they
return nothing until the whole file is checked. For a small file age is quicker, and Python and
TypeScript start slowly. [All numbers and the commands to repeat them](kit/measure/README.md#next-to-other-programs)
are there, and [the comparison](COMPARISON.md) covers more than speed.

## Test a scanner

From the repository root, use Go 1.27 or later to reproduce the counts
in the chart. Go downloads any missing modules listed in `go.mod`.
Scoring needs no scanner and opens no ports.

```sh
cd pqplay
go build -trimpath -buildvcs=false -o pqplay ./cmd/pqplay
./pqplay score docs/scores/openssl.json
```

![A real run of OpenSSL s_client scored by pqplay](pqplay/docs/result.svg)

In the recording, 17 of 97 attempts failed. The 1,102 facts scored
272 right, 0 wrong, 720 silent and 110 failed. Each failed attempt
counts once for each fact about that server.

For a live run, stay in `pqplay/` and use OpenSSL 3.5 or later.
The recording used OpenSSL 4.1.1.
The two lists preview the short selection for TLS and SMTP, the two
protocols this adapter supports. Together they cover 29 of 97 servers
for those two protocols. The short selection exercises every stated
question and answer pair for each protocol.

```sh
./pqplay list --short --protocol tls
./pqplay list --short --protocol smtp
openssl version
./pqplay run --tool openssl --short -o openssl.json
```

Some servers deliberately refuse connections. A run can save answers
and exit 1. If it reports saving `openssl.json`, score that file separately.

```sh
./pqplay score openssl.json
```

The summary comes first, then every answer. Add `--format html -o report.html`
for a page that is easier to read.

Omit `--short` to run the full selection. See the [pqplay README](pqplay/README.md)
for the [lab precautions](pqplay/SECURITY.md) and how to test your own tool.

## Why these two

Using these standards means making choices about keys, file formats and
policies. Checking which systems already use them takes a different kind of
work. A scanner can miss a setting or report one a client cannot observe.

`hybrid-file-crypto` makes the choices once, in a written format that four
separate libraries must agree on. `pqplay` starts servers whose settings are
known, runs a scanner against them and marks its answers.

```mermaid
flowchart LR
  subgraph toolkit["post-quantum-toolkit"]
    subgraph kit["hybrid-file-crypto"]
      spec["One written format"]
      go["Go"]
      py["Python"]
      ts["TypeScript"]
      rs["Rust"]
      spec --> go & py & ts & rs
      vectors["Shared test vectors<br/>and an exchange test"]
      go & py & ts & rs --> vectors
    end
    subgraph play["pqplay"]
      servers["Servers with<br/>known behaviour"]
      marks["Marks for<br/>each answer"]
      servers --> marks
    end
  end
  files["Your files"] --> kit
  scanner["Your scanner"] --> play
```

The two tools share no code and can be used alone. Each has its own architecture
page: [hybrid-file-crypto](kit/docs/architecture.md) and
[pqplay](pqplay/docs/architecture.md).

## See why it matters

[Two short programs](learn/README.md) simulate a quantum computer. One factors 15
and reads a toy RSA message. The other searches for a key, and shows why AES-256
stays.

## How far to trust this

The authors [published their review](REVIEW.md), including what they did not
check. **No outside firm or cryptographer has reviewed this project.** The file
format is a draft and may change before version 1. Do not make it the only
protection of data you cannot afford to lose or expose.

If you can review cryptographic designs, [start here](kit/docs/reviewers.md).

## Programs without Go

There is no release to download yet. [The changes](CHANGELOG.md) say what is new. The [release builder](release/README.md) makes both
programs for Linux, macOS, Windows and Solaris. Two separate builds on one Mac gave the same bytes, and
the page says how to check a download and how to build it again.

## Take part

Wrong facts, new scenarios, adapters for other scanners, and criticism of the
design are all welcome. Issues marked `good first issue` say what done looks like.
Read [Contributing](CONTRIBUTING.md) first, and report sensitive problems as
[Security](SECURITY.md) describes.

## Who made it

[Husnain](https://github.com/husnain-ce) and Claude, the AI model by Anthropic,
built it together. Husnain set the goals and the limits, made the decisions and is
responsible for the project. Claude wrote most of the code and the text, and
reviewed them in separate sessions.

## Licence

Licensed under either of the [Apache License 2.0](LICENSE-APACHE) or the
[MIT licence](LICENSE-MIT), at your option.
