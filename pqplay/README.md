# pqplay

pqplay compares what a scanner reports with what local TLS, mail, SSH and
DNS servers do. It also counts definite claims about settings that no
outside client can determine.

![A film in 40 seconds: a scanner takes silence for a no](docs/video/silence-is-not-a-no.gif)

The film shows one wrong answer from a [recorded run](docs/scores.md) and why it happened.
There is also a [video](docs/video/silence-is-not-a-no.mp4) and [how it was made](docs/video/README.md).

## Example of a score

![OpenSSL s_client results by server family, showing right, silent and failed answers](docs/result.svg)

The recorded run of `openssl s_client` made one attempt per selected scenario.
Of 1,102 facts, 272 were right, 720 went unanswered and 110 belonged to
failed attempts. No answer was wrong, an overclaim or an abstention.

## Quick start

You need Git or a copy of this folder, and Go 1.27 or newer. The tests run with
Go 1.27.5 on Linux, macOS, Windows, Solaris 11.4 and OmniOS. Run these commands
in the `pqplay/` folder of the toolkit, beside the `go.mod` whose module
name ends in `/pqplay`.

```sh
go build -trimpath -buildvcs=false -o pqplay ./cmd/pqplay
./pqplay score examples/finch.json examples/reed.json
```

`make` does the same build. Go uses cached modules and downloads any missing
ones listed in `go.mod`. The second command scores two fictional tools.
It needs no scanner and opens no port. Here are the first three columns
of the verdict table.

```text
Verdict    1. Finchglass  2. Reedlamp
right      3              4
wrong      1              0
overclaim  1              0
abstained  0              1
silent     1              1
failed     0              0
```

Both tools faced six facts. On `two-silent-a`, a dropped connection hides
whether RSA key transport works. Finchglass says no, an overclaim.
Reedlamp answers `unknown` and gets that question right. Save the comparison
as an offline web page with

```sh
./pqplay score examples/finch.json examples/reed.json --format html -o comparison.html
```

## Reproduce the chart

Score the [recorded answers](docs/scores/openssl.json) again with the facts of
today. Only the servers in that file count. Adding other scenarios leaves these
counts unchanged. The first command prints the comparison, with the summary at the top. The second prints
the full report with the verdict on each fact.

```sh
./pqplay score docs/scores/openssl.json
./pqplay score docs/scores/openssl.json --format json
```

The [compact chart data](docs/result.json) keeps the totals, family counts,
tool details and scenario IDs. Redraw it in a separate file and compare
the two on a system with `cmp`.

```sh
go run ./tools/picture < docs/result.json > comparison.svg
cmp comparison.svg docs/result.svg
```

## Measure a real tool

We recorded the example with OpenSSL 4.1.1. Check which program your shell
finds with `openssl version`. If it reports LibreSSL, the adapter stops
before starting a server. Put OpenSSL first on `PATH` and check the version
again. The following command starts one local server at a time for the
97 current TLS and SMTP scenarios. The recording covers 97.

```sh
./pqplay run --tool openssl -o openssl.json
```

In the recording, 17 of 97 attempts failed. Each failure counts once per
fact for that scenario, giving 110 failed facts. Some servers deliberately
drop or refuse connections.

When an attempt fails, `run` can still save the file and exit 1. Check the
message for the saved path. In a shell that stops on errors, run the scoring
command separately.

```sh
./pqplay score openssl.json --format html -o openssl.html
```

For DNS, use `./pqplay run --tool dig -o dig.json`. DiG prints DNS replies.
Its adapter leaves certificate matches and key lengths unanswered.
See [what opens on your computer](SECURITY.md).

## Scores of other programs

[This page](docs/scores.md) has one recorded run each of testssl.sh, Nmap, OpenSSL's client
and DiG, with the wrong answers explained and the recordings to score again.

## Try a shorter run

Use `--short` to check a change quickly. Preview the same selection that
the tool will run by choosing a protocol that its adapter supports.

```sh
./pqplay list --short --protocol tls
./pqplay run --short --protocol tls --tool openssl -o quick.json
./pqplay score quick.json
```

For each protocol, pqplay finds a smallest set that includes every
question and answer pair in scope. That includes `unknown`, both `yes`
and `no` wherever both exist, and both members of any selected twin pair.
For example, the two failed DNS lookups stay together. The command
states the cost it minimised. The catalogue currently has no complete
set of timing estimates, so each server costs one.

Omit `--protocol` to list all protocols or run all those the adapter
supports. You can narrow the search to `--family`. An explicit `--only`
list stands alone. With `list --short --json`, standard output remains
an array and the selection summary goes to standard error.

The report names the scenarios a full run would add within the same
scope. Several servers can give the same answer. A working SMTP upgrade says
little about a slow greeting or a temporary refusal. Keep IDs out of
the tool's decision logic and run the full catalogue before sharing a
comparison. See [how the minimum is proved](DESIGN.md#short-runs).

## Add a scenario

A scenario is a small Go server and the facts about it. The
[worked example](docs/add-a-scenario.md) takes you from an empty file to a
checked fact. We welcome corrections, scenarios and adapters. See
[Contributing](CONTRIBUTING.md).

## Explore the playground

```sh
./pqplay questions
./pqplay list --family config
./pqplay list --question pq.supported --protocol smtp
./pqplay list --question dns.caa --short --json
./pqplay show config-hybrid
./pqplay list --json
```

Use `list --question ID` to see which scenarios make up the counts in
`questions`. The truth column shows `yes`, `no` or `unknown`. Scenarios
without that fact are left out. Combine it with `--family` and `--protocol`
to narrow the list. With `--short`, only answers to that question count
towards the minimum. JSON rows keep all facts and add `question` and
`truth`. An unknown ID gives exit code 2 and the closest IDs by edit
distance. IDs longer than 128 bytes are refused without suggestions.

Families are `config` (TLS settings), `wire` (TLS messages), `net` (loss,
delay and limits), `mail` (SMTP with or without STARTTLS), `ssh`, `two`
(servers that give different answers to different clients), and `dns` (CAA,
DNSSEC, DANE, mail policy, DKIM and MX records). A port is the
base plus the scenario number. For example, number 101 uses 20101 by
default. Use `--base 0` for free ports. A normal port table hides ids and
titles so you can work through an exercise without seeing the answers.

## Try a tool by hand

The lab generates all test keys at run time and keeps private keys in
memory. The source includes no key files. The `--ca` option saves the public
certificate of this lab's temporary authority. Use it only for this exercise.
The chain and stapling scenarios (125, 126, 129, 130 and 131) use a separate
test root, so the saved certificate will not establish trust in those chains.
Read [what opens on your computer](SECURITY.md) before starting a lab.

```sh
./pqplay up --family config --base 0 --ca lab.pem
```

If you need the port for a particular scenario, include `--truth` when you
start `up`. It prints the IDs, lessons and answers with their ports. Restarting
with `--base 0` can change the mapping. To narrow the exercise, use
`--only config-hybrid,config-classical` in place of `--family config`.

For scripts, `./pqplay up --base 0 --json` starts the selected servers,
writes one JSON object per scenario and keeps the servers running.
Each line has `address`,
`port`, `protocol` and `server_name`, plus `mail_port` for DNS scenarios
with a companion SMTP server. Add `--truth` to include the full `scenario`
object. The stop reminder goes to standard error. Default ports reveal
the scenario number by design, so use `--base 0` for a blind exercise.

Leave that terminal open. In another, point your tool at `127.0.0.1` on
a port from the table with the server name `localhost`. Press Ctrl-C in
the first terminal to stop.

With `--family dns`, each port is a name server over UDP and TCP. Ask it about
the name in the table, for example `dig @127.0.0.1 -p PORT
shop.example.test CAA`. A scenario with a mail host also shows a mail port,
which speaks SMTP in place of port 25. See [what to ask each
one](scenarios/dns/README.md).

### Check the certificate signature

Compare `config-complete-chain` (129) with `config-mldsa` (131).
Both use a P-256 leaf key to authenticate the handshake and offer the
same key exchanges. The first intermediate signs the leaf with ECDSA,
the second with ML-DSA-65. Only `cert.post-quantum` changes. Inspect
the signature on the leaf even when the negotiated group is classical.

With each test root explicitly trusted, a Go 1.27.5 client verified
both chains. A Go 1.26.2 client verified 129 and reported an unknown
authority on 131. In inspection mode it received all three certificates,
but its signature check reported an unimplemented algorithm. A failed
verification alone cannot settle which signature was used.

## Run and compare

Install the tool you want to measure separately. See the
[adapter notes](adapters/README.md) for names, versions and limits.
Nobody has compared the sslscan and ssh-audit adapters with the real
tools yet. Their tests use made-up XML and JSON reports.
`run` starts and stops its own lab. Limit it with `--only`, and repeat runs to
see answers that change.

```sh
./pqplay run --tool openssl --only config-hybrid,config-classical --repeat 2 -o two.json
./pqplay score two.json
```

For your own program, see the [generic command and answers format](docs/answers-format.md).
To compare tools, pass both files to `score` as in the quick start. Check
the scenario IDs and number of attempts per ID in the full grid. A family
can mix protocols. With `--family`, each tool runs only the protocols it
supports. An unsupported ID in `--only` is an error. Reports warn when
attempt counts differ and keep all runs. Match the timeouts separately.

Choose `text` (default), `markdown`, `json` or `html` with `--format`.
The [sample Markdown report](answers/testdata/report.md) shows how to
read a comparison of two fictional tools with different coverage.
The HTML report works offline. It shows differences, their reasons, versions, commands and the
answers that changed between runs.

Each attempt gets a fresh server on a free loopback port. Runs are serial,
once per supported scenario by default, with a five-minute timeout per
invocation. Standard output and standard error together may contain up to
1 MiB per invocation. The answers file may contain up to 3,000 runs and
occupy up to 4 MiB. Limit the selection with `--family` or `--only id,id`. Arguments
stay separate. The report records the command template, so leave out secrets. The
runner saves failed attempts too. A version line with invalid UTF-8 counts
as a failed version command. If the run proceeds, it records `unknown`
and exits 1 after saving the answers. An interrupted run can leave a partial
answers file. Use different output names for results you want to keep.

If any scenarios are skipped, `run` prints counts on standard error,
grouped by protocol and reason. For groups of up to 5 IDs it lists
the names too. A filter, an unsupported protocol and the short selection
are separate reasons. Once the file is saved, the
last line gives failed and total attempts, the path and the command to
score it.

| Verdict | How to read it |
| --- | --- |
| right | The answers agree, including an honest `unknown` when nobody can tell. |
| wrong | The tool said yes for no, or no for yes. |
| overclaim | It gave a definite answer that no outside client can establish. |
| abstained | It said `unknown` where the answer could be found. |
| silent | It left this question out, perhaps because it is outside the tool's scope. |
| failed | The run failed. Each stated fact for that run counts here. |

Only questions with a fact for the scenario count. See [how the parts fit
together](docs/architecture.md) and [the design](DESIGN.md)
for the limits on what an outside client can establish. Run
`./pqplay verify` to check the facts independently in memory, which takes
several minutes. A contradiction fails the check. Inconclusive observations
can still give exit 0. Read the final line for any count of unresolved
scenarios and review the individual facts above it. For example, the
checker cannot complete either spelling of the SSH sntrup exchange.

For `pq.default`, the browser-like client sends key shares for
X25519MLKEM768 and X25519, lists P-256 and P-384 as well, offers TLS 1.2 and
1.3, and sends no GREASE values. The difference matters only for
`wire-grease`, which refuses GREASE. A browser that sends it, as Chrome
does, cannot connect there.

### Known limits

No scenario has `yes` as the truth for these questions, so read them with care.

| Question | What a result means | Why there is no `yes` yet |
| --- | --- | --- |
| `group.mlkem768` | Nothing. No scenario states a fact. | No server here settles it. |
| `group.x25519kyber768draft00` | A right answer shows no false alarm, and no more. | Go's TLS library cannot complete the withdrawn exchange. |
| `ssh.kex.sntrup761x25519` | A right answer shows no false alarm, and no more. | Go's SSH library lacks it. |

Many of the newer questions have only one scenario with `yes` and one with
`no`. `./pqplay questions` shows the count for each, so weigh a result by it.
Each DNS scenario serves `shop.example.test` and its unsigned parent
`example.test`. There is no trusted parent chain to check.

The adapters have limits of their own. One OpenSSL handshake cannot show which
key exchange a server prefers. `dig` does not check a signature, compare a
certificate or measure a key, so its adapter says nothing on those. See the
[adapter notes](adapters/README.md).

Use `./pqplay <command> --help` for options. Exit 0 means the command
finished, 1 means a tool, check or operation failed, and 2 means incorrect
use. A report containing wrong answers can still be written successfully.

## With Docker

```sh
docker build -t pqplay .
docker run --rm --name pq-lab --network none pqplay up --family config
```

Keep that terminal open. The project supplies no Finchglass image.
In another terminal, substitute your own tool image and arguments, using
a port from the table.

```sh
docker run --rm --network container:pq-lab finchglass:local 127.0.0.1 20101
```

The second container shares the lab's network namespace, including its
loopback interface. A published host port cannot reach that listener. The
containers still have separate filesystems. For a CA file, mount a shared
directory writable by the lab's non-root user, pass `--ca` with a path
inside it and mount it read-only for the tool, with matching read access.
The lab image contains pqplay alone with its runtime files.

## Credit and licence

Made by [Husnain](https://github.com/husnain-ce) and Claude, the AI model by
Anthropic. It is free software under the [AGPL, version 3](LICENSE). For closed products there is
a [paid licence](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/LICENSING.md). See also the [project notices](NOTICE) and
[Go dependency notices](THIRD_PARTY_NOTICES).

Related work includes Feretzakis and Papaspyridis, *A Ground-Truth Lab
Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange* (arXiv
2612.05462), Delgado, *Observability for Post-Quantum TLS Readiness*
(arXiv 2605.02978), and Edward3113's *pqc-inventory*. See [NOTICE](NOTICE).
