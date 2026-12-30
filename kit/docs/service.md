# The local service

`hfc serve` offers sealing and opening over HTTP on a Unix socket. Use it when
several programs on one computer should share a key without each of them reading
it, or when your language has no library here. The socket code targets macOS
and Linux. The checks so far ran on macOS.

It has no network port and no option for one. Any process that can open the
socket can use the configured operations. The service uses owner permissions.

## Start it

Build or install `hfc` using the [Go instructions](../go/README.md#install).
Start in an empty directory. Count the entire path to `run/hfc.sock` after
resolving links. Keep it under 104 bytes on macOS and 108 on Linux.
Make the keys and policy first.

    umask 077
    hfc keygen encryption --suite hybrid-x25519 --out reader
    hfc keygen signing --suite hybrid-x25519 --out writer
    hfc policy --purpose archive --suite hybrid-x25519 --signed --out policy.txt

Start the service in a folder that only you can write to.

    mkdir -m 700 run
    hfc serve --socket run/hfc.sock --policy policy.txt \
      --key reader --trust writer.pub --to reader.pub --sign writer

| Option | Meaning |
| --- | --- |
| `--socket` | Where the socket is made |
| `--policy` | The policy for every request |
| `--key` | The decryption key. Without it the service does not open files |
| `--trust` | A signer to accept. Can be given more than once |
| `--to` | A recipient of every sealed file. Can be given more than once. Without it the service does not seal |
| `--sign` | The signing key |

One service can handle signed and unsigned purposes in the same policy.
For example, a policy could have both of these purpose lines.

    purpose archive write=hybrid-x25519 read=hybrid-x25519 signed=yes min-version=1
    purpose plain write=hybrid-x25519 read=hybrid-x25519 signed=no min-version=1

Only `archive` uses `--sign` and `--trust`. For `plain`, the same service seals
without signing and opens only unsigned files. A request cannot override this
choice. If no purpose is signed, the service refuses `--trust` and `--sign`
at startup.

All signed purposes share the signing key and trusted signers. All purposes
share the recipient list and decryption key. Sealing keys must match the
purpose's write suite. Opening keys must match the file's suite. Use separate
services if you need different keys, recipients or trust lists.

The service prints one line when ready. SIGINT (Ctrl-C) or SIGTERM stops it.
It removes the socket and gives running requests 10 seconds to finish.

## Use it

Open another shell in the same directory. The following commands show response
headers and write the two response bodies to files. Use unused output names
because curl overwrites files.

    umask 077
    printf '%s\n' 'the books of 2026' > books.txt
    curl --unix-socket run/hfc.sock http://local/v0/health

    curl --fail-with-body --dump-header - --unix-socket run/hfc.sock \
      -H 'Content-Type: application/octet-stream' --data-binary @books.txt \
      -o books.hfc 'http://local/v0/seal?purpose=archive'

    curl --fail-with-body --dump-header - --unix-socket run/hfc.sock \
      -H 'Content-Type: application/octet-stream' --data-binary @books.hfc \
      -o copy.txt 'http://local/v0/open?purpose=archive'

    cmp books.txt copy.txt

curl needs a host name in the URL. The socket selects the service.
**Check curl's exit code before reading the output.** On refusal, curl
writes the error to the output file. Without `--fail-with-body` it can
still exit successfully. With that option it returns a failure code.

| Request | Body | Answer |
| --- | --- | --- |
| `POST /v0/seal?purpose=NAME` | The plaintext | The file |
| `POST /v0/open?purpose=NAME` | The file | The plaintext, only if every check passed |
| `GET /v0/health` | None | `{"status":"ok"}` |

Seal and open take raw bytes of type `application/octet-stream` and return that
type on success. The only parameter is `purpose`. The service chooses keys
from its startup configuration and ignores any signature header in a request.

## Signature results

Check the HTTP status first. The handler sets `HFC-Signature` on each response
it writes. An HTTP error before the handler runs can lack this header.
`ID` is the signer ID printed by `hfc keygen signing`, in 64 lowercase hex digits.

| Header value | Meaning |
| --- | --- |
| `verified ID` | Open checked the signature with this trusted key and every other check passed |
| `signed ID` | Seal signed the file with this key. No incoming signature was checked |
| `unsigned` | The policy requires an unsigned file. No signature was checked |
| `none` | Health response or error. There is no verified signer to report |

## Errors

Errors from the handler use JSON. For example, an unknown purpose gives HTTP 403.

    {"error":"not-allowed","message":"The policy does not know this purpose."}

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `bad-argument` | The purpose is missing or given twice, there is another parameter, or the body ended early |
| 403 | `not-allowed` | The policy or the trusted signers say no, or the service was started without the key for this |
| 404 | `not-found` | There is no such path |
| 405 | `wrong-method` | The path takes another method |
| 408 | `timeout` | The body did not arrive in time |
| 413 | `too-large` | The body is over the limit |
| 415 | `bad-argument` | The body has another content type |
| 422 | `bad-file`, `no-key`, `failed` | The file is damaged, was made for other keys, or did not pass a check |
| 500 | `bad-argument` | The keys that the service was started with do not fit this purpose |
| 503 | `busy` | Too many requests at once. Try again in a moment |

## How it is protected

- **The socket.** The service creates it with mode 0600. It refuses folders
  others can write to, or whose parents let others rename entries.
  It checks standard permissions. Access control lists need a separate check.
- **Existing files.** At startup it removes an existing socket only if
  the same user owns it and three connection attempts all return
  `ECONNREFUSED`. Keep the socket directory private.
- **Size.** The plaintext limit is 256 MiB. Encrypted files may include
  the [format overhead](../SPEC.md#9-limits). If the client announces an
  excessive length, the service refuses the request before reading the body.
- **Time.** The server sets an 8 KiB header limit and gives clients 5 seconds
  to send headers. Once admitted, the request has 60 seconds
  to send its body. The response deadline is 125 seconds from the start
  of the handler. That includes waiting, reading, processing and writing.
- **Connections.** The service accepts up to 32 open connections, including
  clients still sending headers. At capacity it waits for a connection to
  close before accepting another. Idle connections expire after 30 seconds.
- **Requests.** Four seal or open requests run at once. Others on accepted
  connections wait up to 5 seconds and then get `busy`. Four large requests
  can use several GiB because each holds its input and output in memory.
- **Logs.** The service does not log requests. The response headers shown
  by curl can contain signer IDs.

Other programs running as the same user may be able to use the service and
read that user's key files. The service never sends its secret keys to a client.
