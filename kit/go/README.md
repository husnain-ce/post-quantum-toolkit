# hybrid-file-crypto for Go

Encrypt and optionally sign files for one or more recipients. Your program
supplies a policy that says which suites each purpose allows and whether a
signature is required. The package uses only Go's standard library.

**Draft format. Reviewed by its authors only, not by an outside cryptographer.**

The bytes are defined in the [specification](../SPEC.md). The same package exists
for Python and TypeScript, and each one opens what the others write. The
[architecture](../docs/architecture.md) explains how the code is cut into modules.

## Install

Use Go 1.27 or later. In an application with a Go module, add the library with

    go get github.com/husnain-ce/post-quantum-toolkit/kit/go

To install the command from a published version, run

    go install github.com/husnain-ce/post-quantum-toolkit/kit/go/cmd/hfc@latest

To try the command from a source checkout, run these lines in `kit/go`.
Keep the same shell for the command examples.

    work=$(mktemp -d)
    go build -o "$work/hfc" ./cmd/hfc
    export PATH="$work:$PATH"

## Example

If you are trying the checkout, start in `kit/go` and make a separate example
module that uses the copy you just built.

    kit_go=$PWD
    cd "$(mktemp -d)"
    go mod init example.test/hfc
    go mod edit -replace "github.com/husnain-ce/post-quantum-toolkit/kit/go=$kit_go" -require github.com/husnain-ce/post-quantum-toolkit/kit/go@v0.0.0

Save this as `main.go` in that directory or your own application and run `go run .`.

```go
package main

import (
	"fmt"
	"log"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

func main() {
	// The reader makes a decryption key and gives away the public half. The
	// writer does the same with a signing key.
	reader, err := hfc.GenerateDecryptionKey(hfc.HybridX25519)
	if err != nil {
		log.Fatal(err)
	}
	writer, err := hfc.GenerateSigningKey(hfc.HybridX25519)
	if err != nil {
		log.Fatal(err)
	}
	// Save policy.String() for later. Each call to NewPolicy draws a fresh ID.
	policy, err := hfc.NewPolicy("archive", hfc.HybridX25519, true)
	if err != nil {
		log.Fatal(err)
	}

	file, err := hfc.Seal([]byte("the books of 2026"), hfc.SealOptions{
		Policy:  policy,
		Purpose: "archive",
		To:      []*hfc.EncryptionKey{reader.Public()},
		Sign:    writer,
	})
	if err != nil {
		log.Fatal(err)
	}

	opened, err := hfc.Open(file, hfc.OpenOptions{
		Policy:  policy,
		Purpose: "archive",
		Key:     reader,
		Trust:   []*hfc.VerificationKey{writer.Public()},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(opened.Plaintext))

	_, err = hfc.Open(file[:len(file)-1], hfc.OpenOptions{
		Policy: policy, Purpose: "archive", Key: reader, Trust: []*hfc.VerificationKey{writer.Public()},
	})
	fmt.Println(hfc.KindOf(err))
}
```

It prints `the books of 2026` and then `failed`, because the second file lacks
its last byte.

Load the saved text with `hfc.ParsePolicy`. Keep the ID and increase the
version whenever the rules change. Supply the purpose your application expects.
`Inspect` returns unverified claims, including the purpose and signer.
After a successful `Open`, `opened.Header.Signed` tells you whether a signature
was checked and `opened.Header.Signer` identifies the key that verified it.

For a policy with several purposes, check the error from
`policy.RequiresSignature(purpose)` before choosing keys. A signed purpose
requires `Sign` when sealing and a matching public key in `Trust` when opening.
Leave both out for an unsigned purpose. Supplying either there is a
`bad-argument` error.

## The three suites

| Name | Key exchange | Signature |
| --- | --- | --- |
| `hybrid-x25519` | ML-KEM-768 with X25519 | ML-DSA-65 with Ed25519 |
| `hybrid-p384` | ML-KEM-1024 with P-384 | ML-DSA-87 with ECDSA P-384 |
| `pure-1024` | ML-KEM-1024 | ML-DSA-87 |

The first is the usual choice. A key belongs to one suite.

## The command

Start in an empty directory. The last command prints nothing if both files match.

    printf '%s\n' 'the books of 2026' > books.txt
    hfc keygen encryption --suite hybrid-x25519 --out reader
    hfc keygen signing --suite hybrid-x25519 --out writer
    hfc policy --purpose archive --suite hybrid-x25519 --signed --out policy.txt
    hfc seal --policy policy.txt --purpose archive --to reader.pub --sign writer --in books.txt --out books.hfc
    hfc open --policy policy.txt --purpose archive --key reader --trust writer.pub --in books.hfc --out copy.txt
    hfc inspect books.hfc
    hfc id reader.pub
    cmp books.txt copy.txt

`keygen` writes the secret key to the file you name and the public key next to
it, with `.pub` at the end.

Give key paths. Pasting a key can leave it in shell history.
You can repeat `--to`, `--trust` and, for `plan`, `--retire`. Give other options once.

Use a private folder. On POSIX the command checks mode 0600 for
all output files. Windows files inherit the folder's access rules.
Restrict the folder to your account first. No command replaces an existing file.

**Wait for exit 0.** The command writes and syncs a temporary file in the
destination folder. A hard link publishes the complete file in one step.
Where a copy is needed, the command claims the name exclusively.
Readers can see a partial copy.

On a write error, SIGINT or SIGTERM, the command tries to remove its
temporary files and outputs, including both halves of a key pair. It checks
file identities, but names can still change during cleanup. A failed cleanup,
SIGKILL or power loss can leave a temporary file, a partial copy or one
key file. [Check for leftovers](../docs/output.md).
They can contain secret keys or plaintext.

Exit code 0 is success, 1 a failure and 2 wrong use.

On macOS and Linux, [the local service](../docs/service.md) lets other
programs use configured keys to seal or open files.

## Errors

Library errors have type `*hfc.Error`. Use `hfc.KindOf(err)` even when a caller
has wrapped the error.

| Kind | Meaning |
| --- | --- |
| `too-large` | The data is over the limit |
| `bad-file` | The bytes do not have the structure of a file |
| `not-allowed` | The policy, or your list of trusted signers, says no |
| `no-key` | The file was made for other keys |
| `failed` | A cryptographic operation failed. When opening a file, the error does not identify the check |
| `bad-key` | The text is not a valid key of the kind asked for |
| `bad-policy` | The text is not a valid policy |
| `bad-argument` | The call itself is wrong |

A nil or zero policy or key is unusable. Accessors return a zero ID or
version, an empty suite or secret text, a nil public half or false for
`SignsAny`. Display strings are `[empty policy]` and `[empty key]`.
`RequiresSignature` returns `bad-argument` for an empty policy. `Seal` and
`Open` reject missing required values and empty key objects with the same kind.

## Limits

- Whole files are held in memory. Set `MaxPlaintext` in bytes up to 4 GiB.
  Zero selects 256 MiB. Read up to `hfc.MaxFile(limit)+1` bytes so you can
  detect oversized input. The input and output must both fit in memory.
  A 32-bit Go process cannot hold a 4 GiB slice.
- A file has 1 to 64 recipients. Their IDs, the purpose, the time and the size
  can be read by anyone.
- An unsigned file does not say who made it.
- The command uses the 256 MiB plaintext limit. Use the library for larger files.
  The command reads up to 1 MiB per key or policy file. A policy must still fit
  in 65536 bytes. The reader stops at the first excess byte.
- A file can be replayed while the policy and trusted keys still accept it.
  Check a name or sequence number in the content if freshness matters.
- `fmt` hides the content of `Opened`. JSON and XML omit it. Read
  `Opened.Plaintext` explicitly. Keep that field and process dumps out of logs.
- Go may leave copies of a secret in memory. The library cannot erase them all.

## Checks

Run these from the folder `kit/go` of the checkout. The full checks include Unix socket tests on macOS
and Linux. The portable check builds and vets the package and compiles its
tests for Linux, Windows, FreeBSD, Solaris and illumos without running foreign binaries.
Each parser gets one minute of random input during fuzzing.

    make check
    make portable
    make fuzz

To test a fresh set of vectors without replacing the shared file, run

    mkdir -p .cache
    make vectors VECTORS=.cache/vectors.json
    HFC_VECTORS="$PWD/.cache/vectors.json" go test -count=1 -run 'Test(Vectors|VectorDerivations)$' . ./internal/suites

Running `make vectors` without `VECTORS` replaces `../vectors/vectors.json`.
Run every reader against the candidate before changing that shared file.

## Credit and licence

Made by Husnain (github.com/husnain-ce) and Claude, the AI model by Anthropic.

It is free software under the [AGPL, version 3](LICENSE). For closed products
there is a [paid licence](https://github.com/husnain-ce/post-quantum-toolkit/blob/main/LICENSING.md).
