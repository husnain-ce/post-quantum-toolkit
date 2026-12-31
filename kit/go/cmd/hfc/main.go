// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command hfc makes keys and policies, shows key IDs, seals, opens and inspects files, and
// plans their re-encryption.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

const version = "0.1.0"

const usage = `Use:
  hfc keygen encryption|signing --suite NAME --out FILE
  hfc policy --purpose NAME --suite NAME [--signed] --out FILE
  hfc seal --policy FILE --purpose NAME --to PUB [--to PUB ...] [--sign KEY] --in FILE --out FILE
  hfc open --policy FILE --purpose NAME --key KEY [--trust PUB ...] --in FILE --out FILE
  hfc id FILE
  hfc inspect FILE
  hfc --version
  hfc census DIR... [--json]
  hfc plan DIR... --retire KEYID|SUITE... --per-night SIZE [--goal exposure|nights] [--json]
  hfc serve --socket PATH --policy FILE [--key KEY] [--trust PUB ...] [--to PUB ...] [--sign KEY]

Suites: hybrid-x25519 (the usual choice), hybrid-p384, pure-1024.
KEY and PUB are files made by keygen. No command overwrites a file.
`

// wrongUse is an error in the command line itself.
type wrongUse string

func (w wrongUse) Error() string { return string(w) }

type command func(args []string, stdout, stderr io.Writer) error

var commands = map[string]command{
	"keygen": keygen, "policy": makePolicy, "seal": seal, "open": open, "id": showID, "inspect": inspect, "serve": serve,
	"census": censusCommand, "plan": planCommand,
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	// Flag parsers and file errors can quote an argument before we know its role.
	for _, arg := range args {
		if strings.Contains(arg, "secret-decryption.") || strings.Contains(arg, "secret-signing.") || strings.Contains(arg, "hfc0.secret-") {
			fmt.Fprintln(stderr, "hfc: Give a key file name. The key may now be in your shell history, so replace it.")
			return 2
		}
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if len(args) == 0 || commands[args[0]] == nil {
		fmt.Fprint(stderr, usage)
		return 2
	}
	err := commands[args[0]](args[1:], stdout, stderr)
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "hfc: %s\n", explain(err))
	if _, ok := errors.AsType[wrongUse](err); ok || hfc.KindOf(err) == hfc.BadArgument {
		return 2
	}
	return 1
}

func explain(err error) string {
	if e, ok := errors.AsType[*hfc.Error](err); ok {
		if e.Kind == hfc.TooLarge {
			return "The input is over the limit of 256 MiB of plaintext. For larger files, use the library with a higher limit."
		}
		return e.Message
	}
	return err.Error()
}
