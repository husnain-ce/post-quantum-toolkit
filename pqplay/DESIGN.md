# Design

pqplay runs local servers and compares a scanner's answers with the facts
listed for each scenario. The facts are claims you can challenge.

## Why

On a public site it can be hard to tell whether a scanner got a setting
right. In the lab we control the server and the path to it. A single
handshake can miss a second machine that chooses a different group. A rate
limit can end a run early, and a middlebox can drop only the larger offers.

So this playground asks two things. Is the answer right? And does the tool say "I do not know" when nobody outside could know?

## The truth

Every scenario lists facts. Each has a question from a fixed list, an answer
and a reason. A support question can be settled by one successful exchange.
A default question describes a particular client offer.

- **yes, no:** we expect a client to be able to establish the answer with
  documented protocol messages in at most 200 connections and five minutes.
- **unknown:** the reason names a second scenario with a different underlying
  setting and explains why a client cannot tell the two apart. The checker
  compares the observations it can make. The argument for other clients rests
  on the scenarios and their code.

The question is about the address a client reaches, not about a server hidden behind a gateway. If the address itself answers an offer with a refusal, such as a `protocol_version` alert every time, the answer is no. Silence is different: it can also come from the path, so it settles nothing.

We score only questions with a stated fact. An unanswered check on a fact is
different from a fact whose stated answer is `unknown`.

The `verify` command checks facts with an independent client. It reports
contradictions and inconclusive observations separately. Review any
unresolved facts before release, even when the command exits 0.

## The score

One answer to one question gives one verdict:

| Verdict | Meaning |
|---|---|
| right | the truth, including "unknown" where nobody can know |
| wrong | yes for no, or no for yes |
| overclaim | yes or no where nobody outside can know |
| abstained | "unknown" where the answer could be found |
| silent | the tool said nothing about it |
| failed | the tool failed on this scenario |

There is no single number. A tool that answers little and never errs differs from one that answers everything and is sometimes wrong, and one number would hide that. Reports show the counts, per family and per question, and list every wrong answer and every overclaim with the reason. If a scenario is run more than once, answers that change between runs are listed too.

`silent` is not a fault: a tool may not claim to answer a question at all.

## Short runs

Start with the eligible scenarios after filtering. For each protocol
make one requirement per distinct question and stated answer. A missing
fact contributes nothing. Covering these pairs already requires yes and
no wherever both occur, and separately requires unknown wherever it
occurs. A TLS answer can never satisfy an SMTP requirement.

The other constraint is that both members of a twin pair must have
the same selection decision. A unit is a single server or a twin
pair in the same protocol. It covers the union of its facts and costs
the sum of its members' prices. Grouping preserves feasibility and cost
in both directions. The protocol problems are independent, so combining
their minima gives a minimum for the requested scope.

Within a protocol, join pairs that any one unit covers together. Each
connected group can be solved separately because no choice or cost
crosses groups. Keep the original pair and source order inside each
group. This avoids repeating the same search for every tie in another
group and preserves the first minimum.

Use comparable, positive catalogue times in milliseconds for a protocol
when every eligible member has one. Otherwise count scenarios. A delay on
one connection cannot predict a whole invocation. Saved tool timings
vary by scanner and computer and never influence a later selection.

Choosing the most uncovered facts first is cheap but can lose. Suppose
the available sets are `abcd`, `e`, `f`, `abe` and `cdf`. Taking `abcd`
first costs at least three servers. The last two suffice.

Instead, branch on an uncovered pair with few sources. Every completion
has a first source for that pair in permanent number order. Trying each
source and excluding earlier alternatives covers all possibilities.
For a lower bound, take uncovered pairs whose remaining sources are
disjoint. Each needs a separate unit, so their minimum costs can be
added. Stop a branch if it cannot improve the best complete solution.
Ties keep the first solution in a fixed order. The worst case is
exponential, but many catalogue pairs have just one source.

Repeats and failures still appear in the score. Different delays, offer
sequences and paths can give the same pair. A tool tuned to the short
list can miss those behaviours. Use the full run for comparisons and
check the omitted IDs before drawing conclusions.

## Rules for scenarios

- They listen on 127.0.0.1 only, never dial out, never resolve names, and run no other program. A DNS scenario is a name server for two example zones. It answers from its own data and never forwards a query.
- They are servers with ordinary or unhelpful behaviour. Nothing here attacks a scanner: no input meant to crash it, no endless data, no tricks on its parser.
- The handler starts with fresh scenario state. Simulated drops can use a fixed
  seed. Test keys and certificates can change between runs.
- All delays together stay under 30 seconds for a scanner that makes 50 connections, unless the scenario is about slowness and says so.
- Each TCP listener serves up to 256 connections at once and closes excess
  connections. A DNS scenario with a companion SMTP service has two such
  listeners. These closes say nothing about the stated facts.
- The lab generates keys and certificates in memory. A tool that uses
  the lab's public authority certificate can read it from a file.
- Cryptography comes from Go's standard library and golang.org/x/crypto. A scenario that must send a message the library cannot send writes the message's bytes itself, but never its own algorithm.

## Fairness

- Tools are run with the commands shown in the report, and versions are recorded.
- An adapter leaves a question out when the output does not settle it. Reading silence as "no" would make tools look worse than they are.
- If a tool's author shows that a fact or an adapter is wrong, it is fixed, and the results are run again.

## Notes on some scenarios

- `net-alternate` and `net-runs` still test hybrid support. Repeating the same
  browser offer reveals both groups in different orders. Counting only the
  first connection would hide the change. Neither scenario scores `pq.default`.
- A repeated, consistent version refusal settles the question at the address
  the client reached. Matching refusals from a twin cannot justify `unknown`.
  A timeout or internal error leaves version support open.
- The runner passes only the address information, protocol and attribution ID
  to adapters. Both forms of generic output use the file reader's strict
  decoding rules. Reports save the original command template because a
  literal argument can equal a temporary port or scenario ID.
- DiG readings account for default and revoked DKIM keys, complete policy
  versions, the whole MX set and authoritative denials. OpenSSL readings
  use the signature on the leaf. Rescoring saved answers does not rerun
  those parsers.
- In-memory connections enforce write deadlines independently of peer reads.
  The documented file limits are 3,000 runs and 4 MiB including whitespace.
- Reports warn when attempt counts differ by scenario. Restricting totals to
  common runs would hide skipped work, so every recorded attempt stays visible.

## Related work

- Feretzakis and Papaspyridis, *A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange*, arXiv 2612.05462 (December 2026): 12 nginx and OpenSSL servers in the paper and 16 scored ones in version 2 of the data, with labels confirmed from packet captures and four scanners compared. It covers TLS key exchange in depth. This playground adds mail, SSH, DNS, unreliable networks, servers that answer inconsistently, and the "unknown" truth. It does not confirm labels from packet captures.
- Delgado, *Observability for Post-Quantum TLS Readiness*, arXiv 2605.02978 (May 2026): 29 controlled TLS scenarios. It treats "unknown" as a result that can be right, and a definite answer without evidence as an error. The idea behind our overclaim verdict was public there first.
- [PQC Readiness Lab](https://github.com/ocatak/pqc-readiness-lab), arXiv 2612.35590 (December 2026): 16 scored nginx, OpenSSH and Mosquitto configurations with 108 known properties, and scores for eight tools. It is the closest project to this one that we know. It runs widely used servers, which we do not. We add mail, DNS, unreliable networks and facts that no client can know.
- [planted](https://github.com/bobeleva/planted) by bobeleva: nine cases for TLS, key files and source code.
- [pqc_testbed](https://github.com/mmd93ee/pqc_scanner) by mmd93ee: nine server profiles for TLS, SSH, mail and FTP in one Go program.
- pqc-inventory by Edward3113: a scanner with five Docker servers for TLS and SSH.

No code or data from these projects is used here.
