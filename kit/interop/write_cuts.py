# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Interrupt each writer at a known file operation and check the results.

Run after make exchange on a POSIX host. Only the children writing a pair
of test strings in an empty temporary directory receive SIGKILL.
"""

import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import exchange

HERE = Path(__file__).resolve()
KIT = exchange.KIT
SUITE = "hybrid-x25519"
KEYGEN = ("keygen", "encryption", "--suite", SUITE)
DISK_ERRORS = {"ENOSPC": errno.ENOSPC, "EROFS": errno.EROFS}


def python_child():
    from hybrid_file_crypto import output

    target = int(os.environ["HFC_CUT_AT"])
    when = os.environ["HFC_CUT_WHEN"]
    count = 0
    write, sync = os.write, os.fsync

    def put(fd, data):
        nonlocal count
        count += 1
        if count != target or when == "sync":
            return write(fd, data)
        write(fd, data[:1] if when == "prefix" or when in DISK_ERRORS else data)
        if when in DISK_ERRORS:
            raise OSError(DISK_ERRORS[when], when)
        os.kill(os.getpid(), signal.SIGKILL)

    def flush(fd):
        sync(fd)
        if count == target and when == "sync":
            os.kill(os.getpid(), signal.SIGKILL)

    link = PermissionError if os.environ["HFC_PLACEMENT"] == "copy" else os.link
    with (
        patch.object(os, "link", side_effect=link),
        patch.object(os, "write", put),
        patch.object(os, "fsync", flush),
    ):
        try:
            output.write_all(
                [
                    (Path("key"), b"first", output.PRIVATE),
                    (Path("key.pub"), b"second", output.ORDINARY),
                ]
            )
        except OSError as error:
            if when in DISK_ERRORS and error.errno == DISK_ERRORS[when]:
                return
            raise
    raise AssertionError("missed cut")


def rust_tests():
    """Builds the unit tests of the command and returns the path of the program."""
    args = ("test", "--quiet", "--bin", "hfc", "--no-run", "--message-format=json")
    lines = exchange.cargo(*args, stdout=subprocess.PIPE, text=True).stdout.splitlines()
    (path,) = (p for p in (json.loads(line).get("executable") for line in lines) if p)
    return path


def contents(folder):
    return {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@unittest.skipUnless(os.name == "posix", "needs SIGKILL and POSIX permissions")
class Writes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory(prefix="hfc-cuts-")
        cls.addClassCleanup(work.cleanup)
        cls.root = Path(work.name)
        cls.tools = exchange.programs(cls.root, rust=True)
        child = cls.root / "go-child"
        subprocess.run(["go", "test", "-c", "-o", child, "./cmd/hfc"], cwd=KIT / "go", check=True)
        cls.children = {
            "go": [child, "-test.run=^TestWriteCutChild$"],
            "python": [sys.executable, "-B", HERE, "child"],
            "typescript": [os.environ.get("NODE", "node"), HERE.with_suffix(".mjs")],
            "rust": [rust_tests(), "--ignored", "--exact", "output::tests::cut::write_cut_child"],
        }

    def test_read_only_destination(self):
        key, policy, plain, sealed, folder = (
            self.root / name for name in ("reader", "rules", "input", "file", "locked")
        )
        plain.write_bytes(b"content")
        rules = ("policy", "--suite", SUITE, "--purpose", "demo")
        common = ("--policy", policy, "--purpose", "demo")
        seal = ("seal", *common, "--to", key.with_suffix(".pub"), "--in", plain)
        opening = ("open", *common, "--key", key, "--in", sealed)
        for args, dest in ((KEYGEN, key), (rules, policy), (seal, sealed)):
            exchange.must(self.tools["go"], *args, "--out", dest)
        folder.mkdir(mode=0o500)
        self.addCleanup(folder.chmod, 0o700)
        if os.access(folder, os.W_OK):
            self.skipTest("this account can write to a mode 0500 folder")
        for name, tool in self.tools.items():
            for args in (KEYGEN, rules, seal, opening):
                with self.subTest(language=name, command=args[0]):
                    self.assertEqual(exchange.run(tool, *args, "--out", folder / "out")[0], 1)
                    self.assertEqual(list(folder.iterdir()), [])

    def test_cuts(self):
        for name, child in self.children.items():
            for placement, writes in (("link", 2), ("copy", 4)):
                for at in range(1, writes + 1):
                    for when in ("prefix", "write", "sync", *DISK_ERRORS):
                        with self.subTest(language=name, placement=placement, at=at, when=when):
                            with tempfile.TemporaryDirectory(dir=self.root) as tmp:
                                self.cut(name, child, Path(tmp), placement, at, when)

    def cut(self, name, child, folder, placement, at, when):
        env = dict(os.environ, HFC_PLACEMENT=placement, HFC_CUT_AT=str(at), HFC_CUT_WHEN=when)
        env["PYTHONPATH"] = str(KIT / "python/src")
        run = subprocess.run(child, cwd=folder, env=env, capture_output=True, timeout=20)
        if when in DISK_ERRORS:
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(list(folder.iterdir()), [])
            return
        self.assertEqual(run.returncode, -signal.SIGKILL, run.stdout + run.stderr)

        # Each output has one staging write, then a second write only for a copy.
        second = at > (2 if placement == "copy" else 1)
        copying = placement == "copy" and at % 2 == 0
        data = b"second" if second else b"first"
        active = data[:1] if when == "prefix" else data
        final = Path("key.pub" if second else "key")
        expected = {Path("key"): b"first"} if second else {}
        if copying:
            expected[final] = active
        files = contents(folder)
        for path, value in expected.items():
            self.assertEqual(files.pop(path), value)
        self.assertTrue(files.keys().isdisjoint({Path("key"), Path("key.pub")}))
        self.assertEqual(list(files.values()), [data if copying else active])

        # One possible power loss drops unsynced bytes and the staging name.
        # A second can also drop the first directory entry of the pair.
        if copying and when != "sync":
            expected[final] = b""
        self.retry(self.tools[name], expected)
        if len(expected) == 2:
            self.retry(self.tools[name], {final: expected[final]})

    def retry(self, tool, surviving):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            folder = Path(tmp)
            for path, value in surviving.items():
                (folder / path).write_bytes(value)
            code, _ = exchange.run(tool, *KEYGEN, "--out", folder / "key")
            if surviving:
                self.assertEqual(code, 1)
                self.assertTrue(contents(folder) == surviving, "retry changed surviving outputs")
            else:
                self.assertEqual(code, 0)
                self.assertEqual(set(folder.iterdir()), {folder / "key", folder / "key.pub"})


if __name__ == "__main__":
    if sys.argv[1:] == ["child"]:
        python_child()
    else:
        unittest.main()
