# Architecture

pqplay runs locally. One package starts the test servers, another reads
the tool's output and a third compares its answers with the catalogue.

```mermaid
flowchart LR
  subgraph lab["Lab, on 127.0.0.1 only"]
    scenarios["<b>scenarios</b><br/>TLS, mail, SSH and DNS servers<br/>and the facts about each"]
    play["<b>play</b><br/>listeners, test certificates,<br/>the closed list of questions"]
    scenarios --> play
  end

  scanner["Your scanner"]
  adapters["<b>adapters</b><br/>how to call a tool<br/>and read its output"]
  answers["<b>answers</b><br/>compares answers with facts,<br/>writes the report"]
  verify["<b>verify</b><br/>a separate client that<br/>checks the facts again"]
  file[("answers.json")]
  report["Report<br/>text, Markdown, HTML, JSON"]

  adapters -- "command template" --> runner["cmd/pqplay"]
  runner -- "starts" --> scanner
  scanner -- "connects" --> lab
  scanner -- "output" --> adapters
  adapters -- "parsed answers" --> runner
  runner -- "writes" --> file --> answers --> report
  scenarios -- "facts" --> answers
  verify -- "connects in memory" --> lab
```

## The parts

| Package | Job |
| --- | --- |
| `cmd/pqplay` | The command line: selects scenarios, starts the tool, records its version and writes the answers file. |
| `play` | Loopback listeners, an in-memory network for tests, a temporary certificate authority, questions and answers, and the exact search for a short selection. |
| `scenarios` | One folder per family. Each scenario is a small server and the facts about it. |
| `adapters` | Defines each command template and turns the output into answers. The runner starts the tool. |
| `answers` | Reads an answers file as hostile input, gives each fact a verdict and writes the reports. |
| `verify` | Checks the facts with a separate client. Its observations can expose a disagreement when they settle the question. |

## Three rules that shape it

**Scoring is separate from parsing.** The runner gives an adapter an
`adapters.Target` with the host, ports, protocol and scenario ID for attribution.
It keeps the facts, lesson and server factory out of that type. IDs are public,
so a tool could recognise an exercise. Derive answers only from the exchange.
The generic adapter and the file reader share the same strict JSON decoder.

**Facts are checked by somebody else.** The code that builds a server also
states the facts about it, so it would repeat its own mistake. `verify` is
written separately for that reason.

**Not knowing is an answer.** Some servers hide a setting so well that no
outside client can find it. The fact is then `unknown`, and a tool that answers
yes or no is marked for overclaiming. [The design](../DESIGN.md) explains how
such a case is proved, with a twin server that looks the same and has the
opposite setting.

## One run

```mermaid
sequenceDiagram
  participant You
  participant pqplay
  participant Server as Scenario server
  participant Tool as Your scanner

  You->>pqplay: run --tool openssl -o answers.json
  loop every selected, supported scenario and repeat
    pqplay->>Server: start on a free local port
    pqplay->>Tool: start with that port and a time limit
    Tool->>Server: connect as often as it likes
    Tool-->>pqplay: output and exit code
    pqplay->>pqplay: collect this attempt in memory
    pqplay->>Server: stop
  end
  pqplay->>pqplay: save the collected runs in answers.json
  You->>pqplay: score answers.json
  pqplay-->>You: right, wrong, overclaim, abstained, silent, failed
```

Your scanner runs as an ordinary program with your rights. pqplay is not a
sandbox. [Running it safely](../SECURITY.md) says what it opens and writes.

For `--short`, the runner filters by family, protocol and adapter before
calling `play.Short`. The search uses only the catalogue. The answers file
records the scope, including protocols an interruption might prevent the
tool from reaching. When scoring, `answers` repeats the search with the
current catalogue and compares the planned IDs with the distinct attempts
in the file. [Short runs](../DESIGN.md#short-runs) explains the proof.
