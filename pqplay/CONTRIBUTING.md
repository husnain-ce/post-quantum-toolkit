# Contributing to pqplay

Read [the design](DESIGN.md) before changing a fact or a verdict. Use Go
1.27.5 and run commands from the directory containing `go.mod`. Work with
local examples you can share. Keep credentials, private keys, tool binaries
and build output out of the source tree.

## Add a scenario

1. Run `make`, then `./pqplay list` and `./pqplay questions`. Choose an
   unused id and number in the family's range. Keep published ids and
   numbers stable.
2. Follow the [worked example](docs/add-a-scenario.md) to define the
   behaviour, register it in the catalogue and explain each stated fact.
   Keep handlers local, finite and repeatable. Generate keys at run time
   with the Go standard library or golang.org/x/crypto.
3. Test each fact through an in-memory client. For `unknown`, describe
   the opposite case that looks the same and test both where possible.
   Run `./pqplay verify` after rebuilding. Resolve contradictions and
   document any facts the independent client could not observe.

## Add an adapter

1. Check the [adapter notes](adapters/README.md) and the interface in
   `adapters/adapters.go`. For a tool already producing [answers JSON](docs/answers-format.md),
   try the generic adapter first.
2. Put the command builder and parser in `adapters/`. Register the name,
   protocols, version option and functions in `All` in `adapters/registry.go`.
   The runner executes the program. Keep arguments separate and use the
   lab target. Document the tested version, output fields and limits.
3. Add a small, shareable sample under `adapters/testdata/` and describe
   how you made it there. Update the registry and parser tests. Check the
   command and version arguments, unsupported protocols, missing fields,
   damaged output and exit errors. Omit unanswered questions. Use `unknown`
   only for explicit uncertainty. Run `go test ./adapters ./cmd/pqplay`.

## Submit results for a tool

Use the [README instructions](README.md) to run the tool or prepare one
[answers file](docs/answers-format.md) per tool version. Include every
attempt, including failures. For a comparison, use the same scenarios,
timeouts and repeat count for each tool. Check the files with `./pqplay score`
and attach the answers JSON to the change for review so others can rescore it.
A report alone cannot be scored again.

Give the pqplay revision, operating system, Go version, tool versions,
commands, selection, timeouts, repetitions and any skipped cases. Describe
any affiliation with the tool. Remove private paths, credentials and
personal data from arguments and diagnostics before sharing. Mark any
edits. For a disputed result, include the scenario id, question, expected
answer and supporting evidence. Rerun affected cases after a correction.

## Check a change

Add a test that demonstrates the difference, run gofmt on changed Go files
and run `make check` for the build, vet, formatting and race tests. Include
commands, results and anything you could not check in your change description.
Report sensitive problems through the [security contact](SECURITY.md).
Everyone taking part follows the [code of conduct](../CODE_OF_CONDUCT.md).

## Licence notices

Ship [LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT), [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)
with source and binaries. When dependencies change, compare the versions
in `go.mod` and refresh their notices from the corresponding distributions.
