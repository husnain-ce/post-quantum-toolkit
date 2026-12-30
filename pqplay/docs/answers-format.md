# Writing answers

For each scenario record only what the scanner establishes. Use the exact
ids from `pqplay list` and `pqplay questions`. The latter also gives the
applicable protocols. An answer is the string `"yes"`, `"no"` or
`"unknown"`. Omit a question if the tool says nothing about it. An empty
object means it answered none. A timeout or unreadable response is a
failed run, recorded in `error`.

## One invocation

`pqplay run --tool generic` calls a program once per attempt. For example,
with the invented tool Finchglass, the command might be

```sh
./pqplay run --tool generic --tool-version 2.1 --only config-hybrid \
  -o finch.json -- Finchglass '{host}' '{port}' '{ca}' '{scenario}' '{protocol}'
```

Tokens in each argument expand once. The host is normally `localhost`. The
port is a decimal number and the CA path refers to a temporary PEM certificate.
The scenario is the ID to return. The protocol is `tls`, `smtp`, `ssh` or
`dns`. For `dns` the host is `shop.example.test`, the name to ask about. Ask
127.0.0.1 on that port over UDP and TCP. `{mailport}` is the SMTP port of the
mail host, or 0 when the scenario has none.
The executable name is literal. A program can use the id to label its reply.
Derive the answers from the connection alone.

Print one UTF-8 JSON object to standard output, then exit 0. Diagnostics
go to standard error. The two streams together may contain up to 1 MiB.
For this example the object could be

```json
{"scenario":"config-hybrid","answers":{"tls.1.3":"yes","pq.retry":"unknown"}}
```

A complete file with exactly one successful run also works. Its scenario
must match the invocation. Only answer questions listed for that protocol
by `./pqplay questions`. Both forms use the same spelling, type and Unicode
rules as files for scoring. The runner supplies the executable's base name,
the value of `--tool-version` (default `unknown` for generic programs),
the original argument template and elapsed time. A non-zero exit, an error in the
reply or invalid output makes the attempt fail.

## A file for scoring

You can also write a file directly and pass it to `pqplay score`.
Use one file per tool and version. Keep repeated attempts in run order.
Here the tool name and measurements are illustrative.

```json
{
  "tool": "Finchglass",
  "version": "2.1",
  "runs": [
    {
      "scenario": "config-hybrid",
      "answers": {"tls.1.3": "yes", "pq.retry": "unknown"},
      "millis": 47
    },
    {
      "scenario": "config-hybrid",
      "answers": {},
      "error": "time limit reached"
    }
  ]
}
```

- `tool` and `version` are non-blank. `command` is an optional string for the
  report. The runner puts a JSON-encoded array of argument lists in this
  string, each distinct template once, in the order first used. The runner
  keeps the program and arguments as written, including literal values and
  the tokens `{host}`, `{port}`, `{mailport}`, `{ca}`, `{scenario}` and `{protocol}`.
  A report never executes these strings.
- Only a short run adds `short`, for example
  `"short":{"protocols":["tls","smtp"],"family":"two"}`. List the distinct
  protocols selected before shortening. Include `family` only for a family
  filter. Every run must fall inside this scope.
- `millis` is an optional non-negative whole number of milliseconds written
  as a decimal integer. A failed run can omit `answers` or set it to null.
  All its stated facts count as failed. Leave out any partial answers.
- Each file holds 1 to 3,000 runs. The entire UTF-8 object, including
  whitespace, must fit within 4 MiB. Use unique keys and exact spelling.
  Omit comments, extra fields, trailing data and unpaired Unicode surrogates. The reader enforces these rules even where
  a schema validator loses information while parsing.
- The scorer checks scenario ids against the catalogue. A known question
  with no stated fact on that scenario contributes no verdict. The JSON
  **report** from `score --format json` is a separate document with
  `schema_version` and `results`. The optional `coverage_warning` string
  appears when files differ in scenario IDs or attempts per ID. Failed and
  silent attempts count towards coverage. All results remain in file order.
  A short result includes `short_selection` with a `summary`, a Boolean
  `proved_smallest` and an `omitted` array. Each omitted scenario has
  `id`, `protocol` and `title`. The scorer recomputes the plan. Only a matching
  set of attempted IDs gets the proof. A partial file or a changed catalogue
  can lose that match. A full run here means the same scope with `--short`
  removed.

## How each answer counts

| Input | Mark |
| --- | --- |
| The answer equals the fact | It counts as `right`, including `unknown` for `unknown`. |
| Yes for no, or no for yes | It counts as `wrong`. |
| Yes or no for an unknown fact | It counts as an `overclaim`. |
| Unknown for a known yes or no | It counts as `abstained`. |
| Empty object or partial list | Each omitted fact counts as `silent` and each supplied answer gets its own mark. |
| Known question without a fact | The extra answer adds no mark. |
| Scenario without a run | It adds no marks, even for silence. |
| Several attempts | Every attempt counts separately, including repeats and changes of mind. |
| Nonempty error | Every fact counts as `failed`, even if the tool gave some valid answers. |
| Unknown scenario, unknown question, invalid answer or duplicate field | The file is rejected without partial marks, even for a failed attempt. |

Compare the same attempts. Replacing any mistaken, missing or abstaining
answer with the truth adds one `right` and removes its previous mark.
The six counts stay separate. Silence alone says nothing about accuracy.

Text, Markdown and HTML show up to 1,024 bytes of each tool name,
version, command and failure message and label any cut. The chart uses
up to 24 characters of the version before the first parenthetical note.
Use the JSON report for the full fields. It escapes terminal and direction
controls without changing the values a JSON reader gets.

## JSON Schema for an answers file

The `run` definition describes a single entry. For generic standard output
use a successful entry with an answers object and no error. The scorer
also checks that each scenario exists in the build used for scoring.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "pqplay answers file",
  "type": "object",
  "additionalProperties": false,
  "required": ["tool", "version", "runs"],
  "properties": {
    "tool": {"type": "string", "pattern": "\\S"},
    "version": {"type": "string", "pattern": "\\S"},
    "command": {"type": "string"},
    "short": {
      "type": "object",
      "additionalProperties": false,
      "required": ["protocols"],
      "properties": {
        "protocols": {
          "type": "array", "minItems": 1, "uniqueItems": true,
          "items": {"enum": ["tls", "smtp", "ssh", "dns"]}
        },
        "family": {"enum": ["config", "wire", "net", "mail", "ssh", "two", "dns"]}
      }
    },
    "runs": {"type": "array", "minItems": 1, "maxItems": 3000, "items": {"$ref": "#/$defs/run"}}
  },
  "$defs": {
    "run": {
      "type": "object",
      "additionalProperties": false,
      "required": ["scenario"],
      "properties": {
        "scenario": {"type": "string", "pattern": "^[a-z]+(-[a-z0-9]+)+$"},
        "millis": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807},
        "error": {"type": "string"},
        "answers": {"anyOf": [{"$ref": "#/$defs/answers"}, {"type": "null"}]}
      },
      "if": {"required": ["error"], "properties": {"error": {"minLength": 1}}},
      "else": {"required": ["answers"], "properties": {"answers": {"$ref": "#/$defs/answers"}}}
    },
    "answers": {
      "type": "object",
      "propertyNames": {
        "enum": [
          "starttls",
          "tls.1.0",
          "tls.1.1",
          "tls.1.2",
          "tls.1.3",
          "pq.supported",
          "pq.default",
          "pq.retry",
          "pq.required",
          "group.x25519mlkem768",
          "group.secp256r1mlkem768",
          "group.secp384r1mlkem1024",
          "group.mlkem768",
          "group.mlkem1024",
          "group.x25519kyber768draft00",
          "group.x25519",
          "group.secp256r1",
          "kex.static-rsa",
          "kex.prefer-static-rsa",
          "tls.1.2.signed-secp224r1",
          "tls.1.2.ems",
          "tls.1.2.sha1-signature",
          "cipher.3des",
          "cert.post-quantum",
          "cert.expires-within-30-days",
          "cert.expired",
          "cert.weak-key",
          "cert.issuer-sent",
          "cert.ocsp-stapled",
          "cert.name-matches",
          "ssh.pq.supported",
          "ssh.pq.default",
          "ssh.kex.mlkem768x25519",
          "ssh.kex.sntrup761x25519",
          "ssh.kex.sha1",
          "ssh.hostkey.ssh-rsa-sha1",
          "ssh.cipher.aes128-cbc",
          "ssh.hostkey.ssh-dss",
          "ssh.mac.hmac-sha1-96",
          "ssh.hostkey.ssh-ed25519",
          "ssh.kex.group1-sha1",
          "dns.caa",
          "dns.caa.inherited",
          "dns.signed",
          "dns.ds",
          "dns.rsasha1",
          "dns.tlsa",
          "dns.tlsa.match",
          "dns.mta-sts",
          "dns.tls-rpt",
          "dns.dkim",
          "dns.dkim.short",
          "dns.mx.null",
          "dns.mx.no-address"
        ]
      },
      "additionalProperties": {"enum": ["yes", "no", "unknown"]}
    }
  }
}
```
