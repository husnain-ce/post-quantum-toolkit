#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Each library opens what the others wrote, in every suite.

  python3 interop/exchange.py        from the folder kit/

Uses the four command lines, so it also checks that they behave alike. The
programs can be named with HFC_GO, HFC_PYTHON, HFC_TS and HFC_RUST, each a
command with its arguments. Without HFC_RUST, cargo builds the command in
rust/target. Everything else happens in a temporary folder.
"""
import itertools
import os
import pathlib
import shlex
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

KIT = pathlib.Path(__file__).resolve().parent.parent
SUITES = ("hybrid-x25519", "hybrid-p384", "pure-1024")
SIZES = (0, 1, 65536, 200_000)


def cargo(*args, **options):
    """Runs cargo on the Rust library, without a network."""
    program = os.environ.get("CARGO", "cargo")
    where = ["--manifest-path", KIT / "rust/Cargo.toml", "--target-dir", KIT / "rust/target"]
    return subprocess.run([program, *args, "--locked", "--offline", *where], check=True, **options)


def rust_command():
    """Builds the command with optimization and returns its path."""
    cargo("build", "--release", "--quiet", "--bin", "hfc")
    return KIT / "rust/target/release" / ("hfc.exe" if os.name == "nt" else "hfc")


def programs(folder, rust=False):
    """The commands by language. The recorded runs in docs/ show three of them,
    so Rust comes only when the caller asks for it."""
    tools = {}
    go = os.environ.get("HFC_GO")
    if not go:
        go = str(folder / "hfc")
        subprocess.run(["go", "build", "-o", go, "./cmd/hfc"], cwd=KIT / "go", check=True)
    tools["go"] = shlex.split(go) if "HFC_GO" in os.environ else [go]
    tools["python"] = shlex.split(os.environ.get("HFC_PYTHON", f"{shlex.quote(sys.executable)} -m hybrid_file_crypto"))
    tools["typescript"] = shlex.split(os.environ.get("HFC_TS", f"node {shlex.quote(str(KIT / 'typescript/dist/cli.js'))}"))
    if rust:
        named = os.environ.get("HFC_RUST")
        tools["rust"] = shlex.split(named) if named else [str(rust_command())]
    return tools


def run(tool, *args):
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(KIT / "python/src"), env.get("PYTHONPATH")]))
    done = subprocess.run([*tool, *map(str, args)], capture_output=True, text=True, env=env, timeout=120)
    return done.returncode, done.stderr.strip()


def must(tool, *args):
    code, message = run(tool, *args)
    if code:
        raise AssertionError(f"exit {code}: {message}")


def exchange(tools, folder, writer, reader, suite, signed):
    """writer makes the file. reader made the keys and the policy, and opens it."""
    here = folder / "-".join([writer, reader, suite, "signed" if signed else "plain"])
    here.mkdir()
    w, r = tools[writer], tools[reader]
    policy = here / "policy.txt"
    must(r, "keygen", "encryption", "--suite", suite, "--out", here / "me")
    must(w, "keygen", "encryption", "--suite", suite, "--out", here / "other")
    must(w, "keygen", "signing", "--suite", suite, "--out", here / "signer")
    must(r, "policy", "--purpose", "exchange", "--suite", suite, *(["--signed"] if signed else []), "--out", policy)
    sign = ["--sign", here / "signer"] if signed else []
    trust = ["--trust", here / "signer.pub"] if signed else []
    common = ["--policy", policy, "--purpose", "exchange"]
    for size in SIZES:
        plain, sealed, opened = (here / f"{size}.{end}" for end in ("in", "hfc", "out"))
        plain.write_bytes(os.urandom(size))
        must(w, "seal", *common, "--to", here / "me.pub", "--to", here / "other.pub", *sign, "--in", plain, "--out", sealed)
        must(r, "open", *common, "--key", here / "me", *trust, "--in", sealed, "--out", opened)
        if opened.read_bytes() != plain.read_bytes():
            raise AssertionError(f"{size} bytes came back different")
    # One changed byte in the last record or signature must be refused.
    damaged = bytearray(sealed.read_bytes())
    damaged[-1] ^= 1
    (here / "damaged.hfc").write_bytes(damaged)
    code, _ = run(r, "open", *common, "--key", here / "me", *trust, "--in", here / "damaged.hfc", "--out", here / "damaged.out")
    if code != 1 or (here / "damaged.out").exists():
        raise AssertionError(f"a damaged file gave exit {code}")


def main():
    failed = 0
    with tempfile.TemporaryDirectory(prefix="hfc-") as tmp:
        folder = pathlib.Path(tmp)
        tools = programs(folder, rust=True)
        cases = list(itertools.product(tools, tools, SUITES, (False, True)))
        with ThreadPoolExecutor(6) as pool:
            jobs = {pool.submit(exchange, tools, folder, *case): case for case in cases}
            for job, (writer, reader, suite, signed) in jobs.items():
                error = job.exception()
                failed += error is not None
                print(f"{'FAIL' if error else 'ok  '} {writer} to {reader}, {suite}, {'signed' if signed else 'unsigned'}"
                      + (f": {error}" if error else ""))
    print(f"{len(cases) - failed} of {len(cases)} exchanges passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
