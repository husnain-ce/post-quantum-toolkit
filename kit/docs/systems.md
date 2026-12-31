<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Systems and processors

The tests have run on an Apple silicon Mac of ours and on GitHub's hosted
machines with Linux, Windows and macOS. All 23 jobs of the
[workflow](../../.github/workflows/check.yml) passed in
[this run](https://github.com/husnain-ce/post-quantum-toolkit/actions/runs/52943606718)
of 31 December 2026 (UTC). A few tests are skipped on Windows, such as those of POSIX file modes.
A [second workflow](../../.github/workflows/solaris.yml) runs the Go tests in virtual
machines with Oracle Solaris 11.4 and with OmniOS r151054, which is an illumos system. Both passed
on 31 December 2026. There it also seals, signs and opens a file with the command.

| System and processor | Go kit and pqplay | Python | TypeScript | Rust | C reader |
| --- | --- | --- | --- | --- | --- |
| macOS arm64 | tests run here | tests run here | tests run here | tests run here | tests run here |
| macOS amd64 (Intel) | compiled only | source build needed | untested | untested | source build needed |
| Linux amd64 | tests run hosted | tests run hosted | tests run hosted | tests run hosted | tests run hosted |
| Linux arm64 | compiled only | untested | untested | untested | source build needed |
| Linux 386 | compiled only | untested | untested | untested | requires 64 bits |
| Linux arm (32-bit) | compiled only | untested | untested | untested | requires 64 bits |
| Windows amd64 | tests run hosted | tests run hosted | tests run hosted | tests run hosted | requires POSIX |
| Windows arm64 | compiled only | source build needed | untested | untested | requires POSIX |
| FreeBSD amd64 | compiled only | untested | untested | untested | source build needed |
| FreeBSD arm64 | compiled only | untested | untested | untested | source build needed |
| Solaris amd64 | tests run hosted | source build needed | source build needed | untested | source build needed |
| illumos amd64 | tests run hosted | source build needed | source build needed | untested | source build needed |

**What ran on the Mac.** The local workflow rehearsal used Go 1.27.5,
Python 3.11, 3.12 and 3.13 with cryptography 49.0.0, Node 24.11.1 and
Bun 1.4.2. The Rust tests ran with 1.97.1. A hosted job repeats them on Linux with 1.89.0, the oldest version we accept. Python 3.14 compiled the Python sources here. It lacked a matching
CFFI extension to run the library tests. This rehearsal used cached packages
and unpacked the npm tarball. It exercised the service through handlers and
pipes and omitted five tests that bind a Unix socket. The hosted jobs
run those socket tests on Linux and macOS and a local npm install from
the tarball. On Windows they use Git Bash.

**What compiled.** The Go column covers the kit library, file commands,
pqplay and their tests, built with cgo off for the targets marked compiled only. We also
built, vetted and compiled the tests of the Go comparison programs,
measurement worker and examples for Linux amd64 and arm64, Windows amd64,
Solaris amd64 and illumos amd64. The Python measurement
worker uses the Unix `resource` module.

Python bytecode and JavaScript built on this Mac give no evidence about
another host's interpreter, wheel, Node build or provider. A source build
entry describes a requirement. We have no successful build there. The C
reader needs 64-bit sizes, file offsets and POSIX descriptors.

## Solaris and illumos

Start with Go 1.27.5 on amd64. `go tool dist list` lists these two ports
only for amd64. There is no Go SPARC target. Use GNU Make (`gmake`) and
put the XPG4 utilities first for the shell recipes. The hosted jobs run these
commands. Run them from the repository root.

```sh
export PATH=/usr/xpg4/bin:$PATH
export GOTOOLCHAIN=local CGO_ENABLED=0
go -C kit/go test -count=1 ./...
go -C pqplay test -count=1 ./...
```

Go's race detector has no Solaris or illumos target. The usual `make check`
also requires the other runtimes. [The local service](service.md) deliberately
refuses to start outside macOS and Linux. The [rotation example](../examples/README.md)
uses a directory lock. On Solaris and Windows it compiles but refuses to
rotate the archive because Go lacks `syscall.Flock` there. The illumos
build includes the lock. We have only exercised recovery on macOS.

- **Python.** Use Python 3.11 or later. The 49.0.0 release of
  `cryptography` has no Solaris, Intel Mac or Windows arm64 wheel. Plan
  for a source build on Solaris or illumos with Rust, a C compiler, Python
  and libffi headers, and OpenSSL with ML-KEM, ML-DSA and HPKE support in
  the resulting Python package. We have not established that this builds.
- **TypeScript.** Node lists SmartOS x64 as tier 2. That says nothing
  about Oracle Solaris or other illumos distributions. The release list
  has no official Solaris or SmartOS binary. A local port of Node 24.8 or later
  needs WebCrypto with ML-KEM, raw key imports and ML-DSA contexts. We
  have no evidence for Bun on these systems.
- **Rust.** We have not tried the crate on Solaris or illumos. It needs Rust
  1.89 or later and the crates in its Cargo.lock.
- **C.** Follow the [reader build instructions](../interop/reader-c/README.md#solaris-and-illumos)
  for 64-bit compiler flags, library paths and the optional sanitizers.

Try `gmake -C kit python-runtime PYTHON=python3.12` and
`gmake -C kit node-runtime NODE=node` separately. Both run before
`gmake -C kit exchange`. A missing primitive stops that check with one
line of advice. The checks exercise the Python library with a signed
empty file in every suite and the Node library's first-use self-test.

## Files, processes and addresses

These are requirements read from the code. On Solaris and illumos the Go tests
exercise files, processes and loopback servers in one virtual machine each, on
its default filesystem.

- Use a private directory. On ZFS check its inherited access control
  entries and those of the files, for example with `ls -V` on Solaris.
  The POSIX mode check for private output sees only the mode bits.
  Windows uses the directory's access rules. The sticky bit on a shared
  `/tmp` does not make file contents private. A tmpfs is temporary
  storage even after a successful sync.
- The commands stage output on the destination filesystem. They publish
  with a hard link to a free name, or an exclusive copy where links fail.
  Python on Windows uses a rename that refuses an existing destination.
  A crash can leave a [partial copy](output.md).
- Use a folder where nobody else can swap entries. The source must stay
  a regular file. Systems differ on following a symlink as the **source**
  of a link. An existing **destination**, even a dangling symlink, must
  stay untouched.
- pqplay replaces reports by renaming a closed temporary file. On Unix
  an open reader should keep seeing the previous file. Do not rely on
  atomic replacement on Windows. Only the public test certificate gets
  mode 0644. This controls writability on Windows.
- pqplay handles interrupts and termination. On Unix the tool starts in
  its own process group. Cancellation signals that group. On Windows
  only the direct child is stopped. Programs that leave the group can
  outlive a run.
- pqplay requires IPv4 loopback at `127.0.0.1`. DNS scenarios need TCP
  and UDP on the same port. The name `localhost` and the IPv6 loopback
  in a test certificate do not imply an IPv6 listener.

## Repeating the build checks

On a POSIX build host, `make -C kit portable` builds, vets and compiles
Go tests for the ten ports in [the Go Makefile](../go/Makefile). It also
checks the Go comparison programs, measurement worker and examples for the
five targets listed above. To repeat an individual cross build, set `GOOS`
and `GOARCH` and run this in `kit/go` or `pqplay`.

```sh
export GOOS=solaris GOARCH=amd64 CGO_ENABLED=0
go build ./... && go vet ./... && go test -c -o /dev/null ./...
```

The portable code checks are `python3.12 -m compileall -q kit/python/src`
and `make -C kit/typescript typecheck build`. For Rust run `make -C kit rust`. See the [kit checks](../README.md#run-the-checks)
and the [pqplay instructions](../../pqplay/README.md) for native runs.
