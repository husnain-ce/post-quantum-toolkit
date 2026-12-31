#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Measure our commands beside other programs that encrypt files to post-quantum keys.

  AGE=age AGE_KEYGEN=age-keygen RAGE=rage RAGE_KEYGEN=rage-keygen OPENSSL=openssl \\
      python3.12 -B kit/measure/compare.py

A program that is not named is left out. Every call is a new process, as for a
person at a terminal. The programs take turns in a shuffled order, so a slow
moment of the computer does not always hit the same one. Results go to
compare.json, and --quick makes a small run that is only printed. MACHINE names the
computer in the result. compare_picture.py draws the chart.
"""
import argparse
import json
import os
import pathlib
import platform
import random
import shlex
import statistics
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
KIT = HERE.parent
MIB = 1 << 20
SIZES = {"1 KiB": 1024, "1 MiB": MIB, "64 MiB": 64 * MIB, "256 MiB": 256 * MIB}


def call(command, **more):
    """Run a command and return (exit code, seconds, peak resident bytes)."""
    start = time.perf_counter()
    child = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **more)
    _, status, usage = os.wait4(child.pid, 0)
    seconds = time.perf_counter() - start
    child.returncode = os.waitstatus_to_exitcode(status)
    # macOS counts bytes here and Linux counts KiB.
    return child.returncode, seconds, usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def must(command, **more):
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **more)


class Ours:
    keys = "ML-KEM-768 with X25519"

    def __init__(self, name, command, folder, signed=False):
        self.name, self.command, self.folder, self.signed = name, command, folder, signed
        self.env = os.environ | {"PYTHONPATH": str(KIT / "python/src"), "PYTHONDONTWRITEBYTECODE": "1"}
        suite = ["--suite", "hybrid-x25519"]
        self.run("keygen", "encryption", *suite, "--out", folder / "me")
        self.run("keygen", "signing", *suite, "--out", folder / "signer")
        self.run("policy", "--purpose", "x", *suite, *(["--signed"] if signed else []), "--out", folder / "policy")

    def run(self, *words):
        must([*self.command, *map(str, words)], env=self.env)

    def seal(self, source, target):
        words = ["seal", "--policy", self.folder / "policy", "--purpose", "x", "--to", self.folder / "me.pub"]
        words += ["--sign", self.folder / "signer"] if self.signed else []
        return [*self.command, *map(str, words), "--in", str(source), "--out", str(target)]

    def open(self, source, target):
        words = ["open", "--policy", self.folder / "policy", "--purpose", "x", "--key", self.folder / "me"]
        words += ["--trust", self.folder / "signer.pub"] if self.signed else []
        return [*self.command, *map(str, words), "--in", str(source), "--out", str(target)]


class Age:
    keys = "ML-KEM-768 with X25519"
    env = None

    def __init__(self, name, command, keygen, folder):
        self.name, self.command, self.folder = name, command, folder
        # rage makes post-quantum keys without being asked and spells the option --pq.
        must([keygen, *(["-pq"] if name == "age" else []), "-o", str(folder / "key")])
        public = subprocess.run([keygen, "-y", str(folder / "key")], check=True, capture_output=True, text=True)
        (folder / "public").write_text(public.stdout)

    def seal(self, source, target):
        return [self.command, "-R", str(self.folder / "public"), "-o", str(target), str(source)]

    def open(self, source, target):
        return [self.command, "-d", "-i", str(self.folder / "key"), "-o", str(target), str(source)]


class Cms:
    """OpenSSL's CMS. It wants a certificate, and an ML-KEM key cannot sign its own."""

    keys = "ML-KEM-768 alone"
    env = None

    def __init__(self, name, command, folder):
        self.name, self.command, self.folder = name, command, folder
        at = lambda file: str(folder / file)  # noqa: E731
        must([command, "genpkey", "-algorithm", "ML-DSA-65", "-out", at("ca.key")])
        must([command, "req", "-x509", "-new", "-key", at("ca.key"), "-subj", "/CN=test", "-out", at("ca.pem")])
        must([command, "genpkey", "-algorithm", "ML-KEM-768", "-out", at("key")])
        must([command, "pkey", "-in", at("key"), "-pubout", "-out", at("public")])
        must([command, "req", "-new", "-key", at("ca.key"), "-subj", "/CN=reader", "-out", at("request")])
        must([command, "x509", "-req", "-in", at("request"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"),
              "-force_pubkey", at("public"), "-out", at("certificate")])

    def seal(self, source, target):
        return [self.command, "cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER", "-in", str(source),
                "-out", str(target), "-recip", str(self.folder / "certificate")]

    def open(self, source, target):
        return [self.command, "cms", "-decrypt", "-binary", "-inform", "DER", "-in", str(source), "-out", str(target),
                "-recip", str(self.folder / "certificate"), "-inkey", str(self.folder / "key")]


def programs(folder):
    def room(name):
        path = folder / name
        path.mkdir()
        return path

    go = folder / "hfc-go"
    must([os.environ.get("GO", "go"), "build", "-trimpath", "-o", str(go), "./cmd/hfc"], cwd=KIT / "go")
    yield Ours("hfc, Go", [str(go)], room("go"))
    yield Ours("hfc, Go, signed", [str(go)], room("go-signed"), signed=True)
    if rust := os.environ.get("HFC_RUST"):
        yield Ours("hfc, Rust", shlex.split(rust), room("rust"))
    yield Ours("hfc, Python", [sys.executable, "-m", "hybrid_file_crypto"], room("python"))
    node = [os.environ.get("NODE", "node"), "--disable-warning=ExperimentalWarning"]
    yield Ours("hfc, TypeScript", [*node, str(KIT / "typescript/dist/cli.js")], room("typescript"))
    for name in ("age", "rage"):
        if command := os.environ.get(name.upper()):
            yield Age(name, command, os.environ[f"{name.upper()}_KEYGEN"], room(name))
    if command := os.environ.get("OPENSSL"):
        yield Cms("OpenSSL cms", command, room("cms"))


def versions():
    found = {}
    for name, words in (("AGE", "--version"), ("RAGE", "--version"), ("OPENSSL", "version"), ("GO", "version")):
        if command := os.environ.get(name, "go" if name == "GO" else ""):
            shown = subprocess.run([command, words], capture_output=True, text=True, check=True).stdout
            found[name.lower()] = shown.strip().splitlines()[0]
    return found


def damaged(program, folder):
    """Change the last byte of a sealed file and say what opening it leaves behind."""
    plain, sealed, out = folder / "whole", folder / "damaged", folder / "left"
    plain.write_bytes(os.urandom(MIB))
    must(program.seal(plain, sealed), env=program.env)
    data = bytearray(sealed.read_bytes())
    data[-1] ^= 1
    sealed.write_bytes(data)
    code, _, _ = call(program.open(sealed, out), env=program.env)
    left = out.read_bytes() if out.exists() else b""
    same = 0
    for ours, theirs in zip(left, plain.read_bytes()):
        if ours != theirs:
            break
        same += 1
    for file in (plain, sealed, out):
        file.unlink(missing_ok=True)
    return {"exit": code, "file_left": bool(left), "bytes_of_content_left": same}


def main():
    options = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    options.add_argument("--quick", action="store_true", help="two small sizes, three rounds, print only")
    quick = options.parse_args().quick
    sizes = dict(list(SIZES.items())[:2]) if quick else SIZES
    rounds = 3 if quick else 11
    turn = random.Random(20261231)
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        tools = list(programs(folder))
        rows = {tool.name: {"keys": tool.keys, "added_bytes": {}, "seal": {}, "open": {}} for tool in tools}
        for label, size in sizes.items():
            plain = folder / "plain"
            plain.write_bytes(os.urandom(size))
            taken = {(tool.name, step): [] for tool in tools for step in ("seal", "open")}
            for _ in range(rounds):
                for tool in turn.sample(tools, len(tools)):
                    sealed, out = folder / "sealed", folder / "out"
                    for step, command in (("seal", tool.seal(plain, sealed)), ("open", tool.open(sealed, out))):
                        code, seconds, memory = call(command, env=tool.env)
                        if code:
                            raise SystemExit(f"{tool.name}: {step} of {label} gave exit {code}")
                        taken[tool.name, step].append((seconds, memory))
                    if out.stat().st_size != size or out.read_bytes() != plain.read_bytes():
                        raise SystemExit(f"{tool.name}: {label} came back different")
                    rows[tool.name]["added_bytes"][label] = sealed.stat().st_size - size
                    sealed.unlink()
                    out.unlink()
            for (tool, step), values in taken.items():
                times = [round(seconds * 1000, 2) for seconds, _ in values]
                rows[tool][step][label] = {
                    "ms": times,
                    "median_ms": statistics.median(times),
                    "peak_mib": round(statistics.median(memory for _, memory in values) / MIB, 1),
                }
        for tool in tools:
            rows[tool.name]["last_byte_changed"] = damaged(tool, folder)
    machine = os.environ.get("MACHINE") or platform.processor() or platform.machine()
    result = {"machine": machine, "system": platform.platform(), "python": platform.python_version(), "rounds": rounds,
              "versions": versions(), "programs": rows}
    for tool, row in rows.items():
        print(tool)
        for step in ("seal", "open"):
            print(f"  {step}", ", ".join(f"{k} {v['median_ms']} ms {v['peak_mib']} MiB" for k, v in row[step].items()))
        print("  added", row["added_bytes"], "damaged", row["last_byte_changed"])
    if not quick:
        (HERE / "compare.json").write_text(json.dumps(result, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
