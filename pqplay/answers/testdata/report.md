# Scanner results

Coverage differs across files. At least one scenario was skipped or run a different number of times. Totals include every recorded attempt.

## Verdicts by tool

Each fact counts once per recorded run. Tool numbers follow file order.

| Verdict | 1. Ash | 2. Birch | Meaning |
| --- | --- | --- | --- |
| right | 1 | 3 | The answer matches the truth, including unknown. |
| wrong | 1 | 0 | The tool said yes for no, or no for yes. |
| overclaim | 1 | 0 | The tool gave a definite answer that nobody outside can know. |
| abstained | 1 | 0 | The tool said unknown where an answer could be found. |
| silent | 1 | 0 | The tool gave no answer. This may be outside its scope. |
| failed | 1 | 0 | The tool failed on this scenario. |

## Wrong answers and overclaims

### Tool 1, config-example, run 1 (wrong)

Does it accept TLS 1.3? (tls.1.3)

The tool said no. The truth is yes. A TLS 1.3 client completes the handshake.

### Tool 1, net-example, run 1 (overclaim)

Does it support any post-quantum or hybrid key exchange? (pq.supported)

The tool said yes. The truth is unknown. It closes every connection, just like net-twin.

## Answers that changed

| Scenario | Tool | Question | Answers in run order |
| --- | --- | --- | --- |
| config-example | 1 | tls.1.3 | no, yes |
| config-example | 1 | pq.supported | unknown, silent |
| net-example | 1 | pq.supported | yes, failed |

## Failed runs

| Scenario | Tool | Run | Error |
| --- | --- | --- | --- |
| net-example | 1 | 2 | timed out |

## Commands and versions

| Tool | Version | Runs | Command |
| --- | --- | --- | --- |
| 1. Ash | 1.2 | 4 | ash --check localhost |
| 2. Birch | 3 | 2 | birch --quiet localhost |

## Counts by family

| Family | Tool | right | wrong | overclaim | abstained | silent | failed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| config | 1 | 1 | 1 | 0 | 1 | 1 | 0 |
| config | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| net | 1 | 0 | 0 | 1 | 0 | 0 | 1 |
| net | 2 | 1 | 0 | 0 | 0 | 0 | 0 |

## Counts by question

| Question | Tool | right | wrong | overclaim | abstained | silent | failed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| tls.1.3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| tls.1.3 | 2 | 1 | 0 | 0 | 0 | 0 | 0 |
| pq.supported | 1 | 0 | 0 | 1 | 1 | 1 | 1 |
| pq.supported | 2 | 2 | 0 | 0 | 0 | 0 | 0 |

## All scenarios and questions

Run numbers start at 1 for each scenario and tool. A dash means no matching fact or run.

| Scenario | Run | Question | Truth | Tool 1 | Tool 2 |
| --- | --- | --- | --- | --- | --- |
| config-example | 1 | tls.1.3 | yes | no (wrong) | yes (right) |
| config-example | 1 | pq.supported | no | unknown (abstained) | no (right) |
| net-example | 1 | pq.supported | unknown | yes (overclaim) | unknown (right) |
| config-example | 2 | tls.1.3 | yes | yes (right) | — |
| config-example | 2 | pq.supported | no | silent | — |
| net-example | 2 | pq.supported | unknown | failed | — |
