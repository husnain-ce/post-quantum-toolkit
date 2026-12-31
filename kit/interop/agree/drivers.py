# SPDX-License-Identifier: Apache-2.0 OR MIT
"""A request gets one line back from each reader. Time and space per transfer
are linear in its bytes. A stopped driver never counts as a reader's answer.
"""

import base64
import json
import os
import struct
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
WRITERS = ("go", "python", "typescript", "rust")


def program(name):
    """The program on the PATH, unless GO, NODE or CARGO names another one."""
    return os.environ.get(name.upper(), name)


def rust_driver():
    """The first build compiles all packages and can take a minute."""
    rust = KIT / "rust"
    subprocess.run(
        [
            program("cargo"),
            "build",
            "--quiet",
            "--release",
            "--locked",
            "--offline",
            "--target-dir",
            rust / "target",
            "--example",
            "agree-driver",
        ],
        cwd=rust,
        check=True,
    )
    return rust / "target/release/examples/agree-driver"


def build(folder):
    go = folder / "go-driver"
    c = folder / "c-driver"
    subprocess.run(
        [program("go"), "build", "-mod=readonly", "-p", "2", "-o", go, "."],
        cwd=HERE / "go",
        check=True,
        env=dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off"),
    )
    ssl = Path(os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3"))
    subprocess.run(
        [
            os.environ.get("CC", "cc"),
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I.",
            "-I",
            ssl / "include",
            HERE / "driver.c",
            "cases.c",
            "envelope.c",
            "policy.c",
            "keys.c",
            "suites.c",
            "hpke.c",
            "signature.c",
            "-L",
            os.environ.get("OPENSSL_LIBDIR") or ssl / "lib",
            "-lcrypto",
            "-o",
            c,
        ],
        cwd=HERE.parent / "reader-c",
        check=True,
    )
    return {
        "go": [go],
        "python": [sys.executable, "-B", HERE / "driver.py"],
        "typescript": [
            program("node"),
            "--disable-warning=ExperimentalWarning",
            HERE / "driver.mts",
        ],
        "rust": [rust_driver()],
        "c": [c],
    }


def frame(r):
    # reader-c/cases.c already takes length-prefixed binary fields.
    if r["op"] == "key":
        fields = ["key", r["text"], r["public"]]
    elif r["op"] == "policy":
        fields = ["policy", r["text"]]
    else:
        fields = [
            "open",
            r["file"],
            r["policy"],
            r["purpose"],
            r["key"],
            str(r["now"]),
            str(r["limit"]),
            *r["signers"],
        ]
    data = bytearray(struct.pack(">I", len(fields)))
    for field in fields:
        raw = field if isinstance(field, bytes) else field.encode()
        data.extend(struct.pack(">I", len(raw)))
        data.extend(raw)
    return struct.pack(">I", len(data)) + data


def line(r):
    return json.dumps(r, default=lambda b: base64.b64encode(b).decode("ascii")).encode() + b"\n"


def normalize(op, reply):
    if op in ("policy", "key"):
        if reply == "invalid":
            return "bad-" + op
        if reply == "valid":
            return "ok"
        if reply == "valid with different public key":
            return "ok different-public"
        if reply.startswith("valid "):
            return "ok " + reply[6:]
    return reply


class Drivers:
    def __init__(self, processes, keys):
        self.processes = processes
        self.keys = keys

    def exchange(self, name, data):
        process = self.processes[name]
        process.stdin.write(data)
        process.stdin.flush()
        answer = process.stdout.readline()
        if not answer.endswith(b"\n") or len(answer) == 1:
            raise RuntimeError(f"{name} driver did not return an answer")
        return answer[:-1].decode("ascii")

    def seal(self, writer, plain, policy, purpose, now, recipients, sign):
        data = line(
            dict(
                op="seal",
                file=plain,
                policy=policy,
                purpose=purpose,
                now=now,
                recipients=[self.keys[k] for k in recipients],
                sign=self.keys[sign] if sign else "",
            )
        )
        answer = self.exchange(writer, data)
        if not answer.startswith("sealed "):
            raise RuntimeError(f"{writer} could not seal a valid §5 input ({answer})")
        return base64.b64decode(answer[7:], validate=True)

    def read(self, request):
        r = request
        if r["op"] == "open":
            r = dict(r, key=self.keys[r["key"]], signers=[self.keys[k] for k in r["signers"]])
        message = line(r)
        answers = {name: self.exchange(name, message) for name in WRITERS}
        answers["c"] = normalize(r["op"], self.exchange("c", frame(r)))
        return answers


@contextmanager
def drivers(keys):
    env = dict(os.environ, PYTHONPATH=str(KIT / "python/src"))
    with tempfile.TemporaryDirectory(dir=HERE) as tmp, ExitStack() as stack:
        processes = {}
        for name, command in build(Path(tmp)).items():
            proc = stack.enter_context(
                subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    env=env,
                )
            )
            stack.callback(proc.kill)
            processes[name] = proc
        yield Drivers(processes, keys)
        for name, proc in processes.items():
            proc.stdin.close()
            if proc.wait(timeout=3) or proc.stdout.read():
                raise RuntimeError(f"{name} driver failed or gave extra answers")
