# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run with Python 3.11+ and cryptography>=49, Go 1.27 and Node 24.8+ on PATH.

    python3.12 -B kit/examples/check.py

The runner uses the standard library. Each example uses this checkout of
the kit. All generated keys, files and binaries live in temporary folders.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = "github.com/husnain-ce/post-quantum-toolkit/kit/go/cmd/hfc"


def check(work: Path) -> None:
    tools = work / "bin"
    tools.mkdir()
    env = dict(
        os.environ,
        GOTOOLCHAIN="local",
        GOPROXY="off",
        GOWORK="off",
        PATH=str(tools) + os.pathsep + os.environ["PATH"],
        PYTHONPATH=str(HERE.parent / "python/src"),
        PYTHONDONTWRITEBYTECODE="1",
        TMPDIR=str(work),
    )

    def run(*args: str | Path) -> None:
        subprocess.run(args, cwd=work, env=env, check=True, timeout=240)

    go = ("go", "-C", HERE)
    run(*go, "build", "-p", "2", "-o", tools, "./rotation", CLI)
    run(*go, "test", "-p", "2", "-count=1", "./rotation", "./payroll", "./walkthrough")

    # Exercise main as well as the crash test's individual checkpoints.
    suite = "hybrid-x25519"
    for name in ("old", "next"):
        run("hfc", "keygen", "encryption", "--suite", suite, "--out", name)
    run("hfc", "policy", "--purpose", "archive", "--suite", suite, "--out", "policy")
    archive = work / "archive"
    archive.mkdir()
    (work / "input").write_bytes(b"sample")
    args = ("--policy", "policy", "--purpose", "archive")
    item = archive / "item.hfc"
    run("hfc", "seal", *args, "--to", "old.pub", "--in", "input", "--out", item)
    first = subprocess.run(
        ["rotation"], cwd=work, env=env, check=True, capture_output=True, timeout=240
    )
    if (
        b"Keep both keys" not in first.stderr
        or b"All archive files checked" not in first.stdout
    ):
        raise RuntimeError(
            "rotation did not report when the old key may still be needed"
        )
    rotated = item.read_bytes()
    run("rotation")
    if item.read_bytes() != rotated:
        raise RuntimeError("a second rotation changed a completed file")
    run("hfc", "open", *args, "--key", "next", "--in", item, "--out", "copy")
    if (work / "copy").read_bytes() != b"sample":
        raise RuntimeError("rotation changed the contents")

    run(sys.executable, "-B", "-W", "error", HERE / "payroll/test_payroll.py")
    run(os.environ.get("NODE", "node"), "--test", HERE / "upload/upload.test.mts")
    print("Rotation, payroll and upload passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hfc-examples-") as root:
        check(Path(root).resolve())
