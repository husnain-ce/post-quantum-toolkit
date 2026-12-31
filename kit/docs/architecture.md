# Architecture

Go, Python, TypeScript and Rust implement the same format. Each library runs
inside your program as one package with separate modules. Other software
can use the optional [local service](service.md).

![Your program calls the library's api module. Api calls envelope, policy and keys. Envelope calls policy, format, keys and suites. Policy and keys call suites, the only module that calls cryptography](boards/architecture.png)

## The modules

| Module | Knows | Does not know |
| --- | --- | --- |
| `api` | Public calls, types and errors | Record layout |
| `envelope` | The order of steps in [SPEC](../SPEC.md) sections 5 and 7 | Suite-specific implementations |
| `policy` | Which suite a purpose may write and read | Files and keys |
| `keys` | The text form of keys and their identifiers | Files and policies |
| `format` | Where each field sits, and every limit on it | Any cryptography |
| `suites` | The three suites, and how to call the vendor's library for each | Files, policies, text |

The shared definitions include errors and limits. See Go's `internal/rules`,
Python's `common` and `errors`, and TypeScript's `shared`.

The black arrows between the modules are the permitted imports. Each library tests
its own, and the Go test also compares them with the picture. The file parser handles public structure. The `suites` modules call
the cryptographic libraries. The rest of the code looks up suites by name
or number, compares them and uses their sizes and operations.

## Writing and reading

![The steps of sealing and opening one file](boards/simulation.gif)

[This page](boards/README.md) describes the picture. In order, the modules do this.

```mermaid
sequenceDiagram
  participant App
  participant Envelope
  participant Policy
  participant Suites
  participant Format

  App->>Envelope: seal(plaintext, policy, purpose, recipients, optional signer)
  Envelope->>Policy: which suite may this purpose write?
  Policy-->>Envelope: one suite and a signing rule
  Envelope->>Suites: wrap the same fresh file key for each recipient
  Envelope->>Format: build the header
  Envelope->>Suites: tag the header, encrypt records, sign if required
  Envelope-->>App: file

  App->>Envelope: open(file, policy, purpose, key, trusted signers)
  Envelope->>Policy: reject trusted signers for an unsigned purpose
  Envelope->>Format: check size and read structure
  Envelope->>Policy: is this file allowed here?
  Envelope->>Suites: check the signature if signed
  Envelope->>Suites: unwrap, check the tag, decrypt every record
  Envelope-->>App: plaintext, only when all of it is good
```

With already loaded keys, Open checks the policy and any required signature
before unwrapping. The application supplies the policy and expected purpose.

## The local service

`hfc serve` wraps the Go library. On macOS and Linux it uses a mode 0600
Unix socket. It holds the keys and policy. Clients send the purpose and
bytes over HTTP with the required content type. Use it when
several programs on one computer should share a key without each of them reading
it, or when your language has no library here. See [the service](service.md).

The library calls work without the service. They take keys, policies and
data in memory. The commands handle files and the service handles HTTP.

## Why four libraries and one text

The [specification](../SPEC.md) is the contract. Separate implementations
can still share dependencies. For example, Python and the C reader use
OpenSSL. We compare results in four ways.

- The libraries and the C reader run the [test vectors](../vectors/README.md).
- The [exchange test](../interop/exchange.py) uses the four library commands
  to write and open files in every suite, signed and unsigned.
- [Agree](../interop/agree/README.md) compares five readers with expected
  results for generated inputs. It can catch a shared mistake if the
  expected result is right and the test covers the case.
- The [model](../interop/model/README.md) groups inputs by which checks
  pass. It compares the five readers' final answers on one example per row
  and suite with positive limits. A separate check covers a zero limit.

The [C reader](../interop/reader-c/README.md) reports a length and digest.
It cannot write files. Agreement does not rule out a shared interpretation
of an ambiguous sentence.

## Finding what is still on an old key

The Go command offers `hfc census` and `hfc plan`. The census connects
files through claimed recipients **or signers**, using union-find. This
does not show who can decrypt a file or who must move together. The planner
schedules selected files under a nightly byte limit. See [census and plan](census.md).

## Decisions and their price

| Decision | What it costs |
| --- | --- |
| Three fixed suites and no options | Someone who needs another algorithm waits for a new suite |
| Open withholds the result until every check passes | Allow memory for input, output and working copies. Plaintext defaults to 256 MiB and cannot exceed 4 GiB |
| Seal and Open require a policy | Save the policy or keep it in the application. Inspection needs no policy |
| Recipient IDs are visible | Two files for the same key can be linked |
| Platform primitives | Each runtime's version sets what the library can do |
