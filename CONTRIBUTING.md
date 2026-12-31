# Contributing

Pick an issue, or open one to say what you want to change. Small changes can
go straight to a pull request. Use the [pull request template](.github/PULL_REQUEST_TEMPLATE.md)
to explain the change and record which checks you ran.

Run each command from the folder in its row. The Makefiles need Make
and a POSIX shell. For Go race tests, enable cgo and use a supported
operating system and processor.

| Folder | Check | Needs |
| --- | --- | --- |
| `pqplay` | `make check` | Go 1.27, a C compiler and the modules in `go.mod`. Read [its guide](pqplay/CONTRIBUTING.md) |
| `kit/go` | `make check` | Go 1.27, a C compiler for race tests and permission to use local sockets on macOS or Linux |
| `kit/python` | `make check` | Python 3.12 by default, cryptography 49 or later, Ruff, mypy and uv with setuptools 77.0.3 or later cached for the offline build |
| `kit/typescript` | `make check` | Node 24.8 or later, npm, pnpm, Bun and the locked development dependencies |
| `kit` | `make exchange` | Go 1.27, Python 3.11 or later with cryptography 49 or later, Node 24.8 or later and pnpm for the TypeScript build. Set `PYTHON=python3.12` if needed |

For a change to a server or a fact, run `PQPLAY_VERIFY=1 make check`
in `pqplay/`. This also compares all scenarios with in-memory clients
and repeats the catalogue in shuffled orders. The SSH scenario tests
check the six facts about failed sntrup exchanges that the general
verifier leaves open.

## Rules for the kit

- The [specification](kit/SPEC.md) comes first. A change in what files look like
  starts there, with a new test vector, and then reaches all four libraries.
- Do not add an algorithm of your own, an option that weakens a suite, or a
  runtime dependency.
- Only the `suites` module calls cryptography. A test checks it.

## Rules for everything

Every new behaviour or fact needs a test that fails without it. Use generated
test keys only. Leave out credentials, private paths and data about other
people's systems. Do not test hosts you do not own.

## Your rights and ours

The project is under the AGPL, and Husnain also offers [paid licences](LICENSING.md) for closed
products. Both need your permission for your part. When you open a pull request and tick the box about licensing,
you say that:

- you wrote the change, or have the right to give it to us
- you publish it under the [AGPL, version 3](LICENSE)
- Husnain (github.com/husnain-ce) may also license it to others on other terms, including paid ones, for ever and
  without paying you

You keep the copyright and may use your own work in any way you like. If you do not want
to give the third permission, open an issue that describes the problem. That helps too.

Everyone follows the [code of conduct](CODE_OF_CONDUCT.md).
