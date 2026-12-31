<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Should we use this?

This page is for a CTO or an architect. It takes about three minutes.

## Decide

| You want to | Do this |
| --- | --- |
| Protect files in production this quarter | Use [age](https://github.com/FiloSottile/age), or OpenPGP with [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html). Both are ahead of us in review and in use |
| Learn what a move to post-quantum files involves | Run [hybrid-file-crypto](../kit/README.md) as a pilot beside what you have |
| Get signed files with rules that the reader sets | Study our [policy](../kit/SPEC.md#4-policy), and plan for the format to change |
| Check whether your scanner can be believed | Use [pqplay](../pqplay/README.md) today. It touches no production system |
| Compare all the options | Read the [comparison](../COMPARISON.md), including where others are ahead |

## What you take on

| | hybrid-file-crypto | pqplay |
| --- | --- | --- |
| Maturity | 0.1. The format is a draft and may change before version 1 | 0.1. Its catalogue and answer format may change |
| Form | A library in Go, Python, TypeScript and Rust, and a command | One command |
| Dependencies | Go: none. Python: `cryptography`. TypeScript: none at run time | `golang.org/x/crypto` and `x/sys` |
| Runs on | [Linux, macOS and Windows](../kit/docs/systems.md). The Go programs also on Solaris and illumos | The same as the Go programs |
| Servers to operate | None. A local service is optional | None |
| Licence | [AGPL, version 3](../LICENSE), or a [paid licence](../LICENSING.md) for closed products | The same |
| Price | Free under the AGPL. No support contract | The same |
| Behind it | [One maintainer](https://github.com/husnain-ce), working with Claude, the AI model by Anthropic | The same |

## The risks, and what limits them

- **The design may have a flaw.** Nobody outside has reviewed it. Keep the original data, or a
  second copy protected in another way, until somebody has.
- **The format may change.** There is no promise yet that version 1 opens files from version 0. Write down the
  commit you use, keep that program, and plan to seal the files again.
- **The project may stop.** The format is [written down to the byte](../kit/SPEC.md), with
  [531 test cases](../kit/vectors/README.md) and readers in several languages. The AGPL lets you keep
  a copy and change it. That is your way out if we disappear.
- **The AGPL has conditions.** Use inside your organisation asks for nothing. A product that contains the code
  must share its source, or needs the paid licence. Show [the licensing page](../LICENSING.md) to your lawyer before you build on it.
- **Large files need memory.** The library holds the whole file, by default up to 256 MiB, so that it can check
  everything before it returns anything. [The measurements](../kit/measure/README.md) show the cost.
- **Keys are your work.** Losing a key loses the files. The [page for security teams](security-teams.md) has the steps.

## A pilot in one week

1. **Day 1.** A developer runs [the ten-line example](../README.md#encrypt-a-file) and one of the
   [three worked examples](../kit/examples/README.md).
2. **Day 2.** The security lead reads [the page for security teams](security-teams.md) and lists what is missing for you.
3. **Days 3 and 4.** Seal copies of real files, with a recovery key. Measure time and memory on your own machines.
4. **Day 5.** Lose the main key on purpose and recover the files. Then decide.

Stop the pilot if you need certification, a support contract or hardware keys. We have none of them.

## Leaving

Open each file with `hfc open`. The result is your original file, byte for byte. Nothing else
needs to be undone: there is no account, no server and no database.
