# What we found in our own review

This page lists what the authors found when they reviewed this repository before
its first release, and what they did not look at. **It is not an independent audit.**
No outside firm or cryptographer has reviewed this project.

Claude wrote most of the code. Claude and GPT-6.3 Astra, a model from OpenAI, then
reviewed it in separate sessions, and were asked to prove each finding with a program
where they could. Husnain decided what to change. Two models can share a blind spot.
That is why the last section matters.

## Changes from the December 2026 draft

The first draft had two test programs and no library. Its review is the reason why
version 0 looks the way it does.

| Found | How serious | What happened |
| --- | --- | --- |
| Opening took time that grew with the square of the size of the file | Medium | Each library sets the space aside once, and has a test for it |
| Anyone could turn a signed P-384 file into a second valid one with other bytes, by replacing `s` with `n - s` | Medium | Only the low `s` is valid now |
| The draft allowed more than one spelling of an X25519 key | Low | Section 3.2 now specifies a single encoding |
| The payload key did not depend on the header. With a broken random generator two files could share a key stream | Note | The key now depends on the header tag |
| Some rules were clear only from the implementation | | Sections 5 and 7 give the layout and the order of checks |

## `hybrid-file-crypto`

| Found | How serious | What happened |
| --- | --- | --- |
| Three libraries accepted a second spelling of the sender's X25519 key. The C reader refused it | Low | Section 7 now covers the selected entry. All four readers refuse the two regression cases |
| Go opened an unsigned file even though the caller supplied trusted signers for an unsigned purpose | Medium | The library now rejects this call before parsing the file |
| The service could not handle both kinds of purpose together | Medium | One service serves both. Each answer says which signer was used or verified, or that the file is unsigned |
| The local service limited active requests but left idle connections out of the count | Low | It accepts at most 32 connections at a time |
| The Python command could replace a file that another program made at the same moment, on drives without hard links | Low | It creates the file in one step that fails if the name is taken |
| `MaxFile(0)` in Go did not mean the default, although the other limits did | Low | It does now |
| TypeScript treated the string `"no"` as true for `signed` | Low | The policy builder requires a boolean there and throws `bad-argument` for that string |
| The planner for re-encryption needed four nights where three were enough | Low | It can now look for the shortest plan, and it says when the plan is proved shortest |

A second review of the finished code, on 30 December 2026, found the first six rows here.
Reading the three libraries side by side afterwards found the rest.

| Found | How serious | What happened |
| --- | --- | --- |
| The TypeScript command read its input without a limit. Given an endless input it reached 6 GiB before we stopped it | Medium | All three commands accept key and policy inputs up to 1 MiB and read one extra byte to detect excess. The policy parser limits the document to 65,536 bytes |
| A secret key pasted where a command expects a file name was printed back | Low | Before parsing options, the commands reject arguments containing one of [three key markers](kit/vectors/PARITY.md#commands) without repeating it |
| Ctrl-C could leave an empty or temporary file behind | Low | The commands finish the step they are in, try to remove their files and exit |
| The libraries named different errors when several arguments were wrong at once | Low | Section 5 gives the order. The same 126 cases run in each library |
| One unreadable file ended a census or a plan | Low | They skip it, list it, finish the rest and exit 1 |
| Printing an empty Go key or policy caused a panic | Note | It prints a marker, and operations return `bad-argument` |
| Two names for one folder made the census count its files twice | Low | Folders are compared after links in their names are followed |
| Go and TypeScript could not write to drives without hard links | Low | They copy into a new file there, as Python did |
| A repeated option silently replaced the first one | Low | The shared commands reject repeated single-value options and repeated `--signed`. Only `--to` and `--trust` take multiple entries |

A pass on 30 December 2026 [tested selected consequences of the rules](kit/docs/rules-and-tests.md)
in disposable copies and followed [secrets](kit/docs/secrets.md) and [output files](kit/docs/output.md)
through each command.

| Found | How serious | What happened |
| --- | --- | --- |
| Printing or logging an opened file in Go or TypeScript showed its content | Medium | Printing, JSON and `console.table` leave it out. Read the plaintext field to get it |
| A Python error kept the key text, seed or content it was given, where a crash report could collect it | Medium | The error is raised again without them. The caller's own variables are still visible to such tools |
| After a failed write the commands could delete a file that another program had put under the same name | Medium | They compare the identity of the file first. A very small window remains, so use a private folder |
| TypeScript hid the real disk error when its cleanup failed too | Low | It reports the first error and says that files may remain |
| One test accepted a wrong time in the output of `inspect` | Low | It checks the time and the policy |

A last pass on 31 December 2026, before publishing, found these.

| Found | How serious | What happened |
| --- | --- | --- |
| Somebody who can write to a folder could swap a file for a pipe during a census, and the command waited forever | Low | It opens files without waiting and reports that they changed |
| The commands warned when others could read a secret key, but not when others could change it | Low | They warn about both |
| The C reader accepted a clock after the year 9999, and the other three did not | Low | [Section 1](kit/SPEC.md) has one range for all four |

[Agree](kit/interop/agree/README.md) reproduced the sender key and unsigned purpose
differences at the top of this section.
A five-minute run on 30 December 2026 with seed `3814824031192860122`
compared 101,474 cases with no disagreements. A seed repeats choices.
The time budget affects the count and writers draw fresh randomness.

## `pqplay`

| Found | How serious | What happened |
| --- | --- | --- |
| A tool could answer a question marked unknown for two rotating pools and be charged an overclaim | High | Those pools no longer grade that question |
| The checker accepted "unknown" after a clear version refusal | High | A repeated version refusal now contradicts "unknown" |
| Adapters received the expected answers | Medium | The target type omits those answers |
| One DNS test server published a mail key on the second attempt, while the expected answer stayed "no". An accurate tool could be marked wrong | High | A test checks for the same observations across four passes through the catalogue, shuffling the last three |
| The hosted check passed although it had skipped the comparison of servers with their answers | Medium | The comparison is switched on, and a test looks for the setting |
| The checker confirmed "unknown" from two observations that were never made | Medium | It needs an attempt on both sides |
| Long or crafted output of a scanner could spoil a report | Medium | Human-readable reports shorten tool names, versions, commands and errors after 1,024 bytes. JSON keeps the strings and escapes control and direction characters |
| Two paths disagreed about which answers to accept | Medium | The file and single-run readers share strict decoding |
| A small input with many runs made a large report | Medium | An answers file holds at most 3,000 runs |
| The DNS adapter misread cases including a revoked DKIM key | Medium | Tests cover revocation, policy versions, MX sets and absent records |
| The testssl.sh adapter told it to stop at its first warning, and could not read a report when testssl.sh printed a warning while writing it. It counted complete scans as failures of testssl.sh | Medium | The scan goes on after a warning, and the report has a file of its own. We found this before we published [scores](pqplay/docs/scores.md) |
| The ssh-audit adapter treated a JSON `null` list or row as a successful observation | Medium | Either one now fails the attempt |
| A version line with invalid UTF-8 changed when saved to JSON | Low | The runner treats it as a failed version command |
| The Go 1.26 build omitted two scenarios, so the catalogues differed | Medium | Go 1.27 is required |
| A timeout could leave child processes running | Low | On Unix the runner signals the process group. On other systems it stops the tool itself |
| Reports did not say when two tools had been given different work | Note | Full reports warn on unequal coverage and retain each run |

## What the tests cover

- **Changed files.** All four libraries test changes to individual bytes and
  truncation of small files.
- **Readers.** The [531 cases](kit/vectors/README.md) cover 117 key checks,
  100 policies, 9 intermediate results and 305 attempts to open files.
  Go, Python, TypeScript, Rust and C run them. C only reads.
- **Writers.** The [exchange test](kit/interop/exchange.py) pairs each of the
  four library commands with all four, including itself. It covers three
  suites, signed and unsigned, at four sizes.
- **Reading decisions.** A [model of section 7](kit/interop/model/README.md) enumerates
  52,428 combinations of facts. Five readers matched its final answer for one example
  per row and suite at positive limits. A separate check covers the [different meanings
  of zero](kit/SPEC.md#9-limits). The model does not observe intermediate steps.
- **Reference examples.** The [TypeScript tests](kit/typescript/test/suites.test.ts)
  check three HPKE examples from Go's test data and two HKDF examples.
  The Go tests also check the message to sign against the two worked examples
  of RFC 10073, appendix D. We read our section 6 against that RFC too. Labels,
  order, hash and context agree. We store the ECDSA half as `r || s` and not as
  DER, and refuse a high `s`, which the RFC allows. We have no comparison here
  with a complete composite signature published by others.
- **Local servers.** pqplay's lab binds to IPv4 loopback. A scanner runs
  separately, with the caller's permissions.
- **Recorded answers.** Scoring the [saved OpenSSL run](pqplay/docs/scores/openssl.json)
  gives 272 right, 720 silent and 110 failed facts. These are scores for
  that run, not an independent check of every server setting.
- **Input handling.** pqplay tests strict answers parsing and escaping in
  reports. The Go kit ran its format, key and policy fuzz tests for one
  minute each without a reported crash.

## Limits of the evidence

- **The choice of algorithms and the design.** That needs a cryptographer from outside
  the project. [Start here](kit/docs/reviewers.md) if you are one.
- **The cryptography underneath.** We rely on Go's standard library, OpenSSL and the
  runtimes of Node and Bun.
- **Timing and memory.** We did not measure side channels, and we do not promise that
  secrets disappear from memory.
- **Other systems.** The tests pass on one Mac of ours and on hosted Linux, Windows and macOS
  machines. On Solaris 11.4 and OmniOS only the Go programs run. For other systems we have only compiled them. [This table](kit/docs/systems.md)
  shows what was done for each.
- **Real scanners.** Tests use [handwritten samples](pqplay/adapters/testdata/README.md)
  for Nmap, testssl.sh, sslscan and ssh-audit. Only the OpenSSL and DiG samples are recordings.
  The first two ran for the [scores](pqplay/docs/scores.md), on one Mac.
- **Long runs.** Random testing ran for minutes, not for days.

If you find something, [tell us](SECURITY.md). A finding that proves this page wrong is
the most useful kind.
