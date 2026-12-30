# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the Go writer and Python reader with separate private folders."""

import sqlite3
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import hybrid_file_crypto as hfc

HERE = Path(__file__).resolve().parent
SUITE = "hybrid-x25519"


# Run the real receiver and stop without context managers or cleanup.
# SQLite owns the transaction, so observe it at the connection boundary.
INTERRUPT = """
import os, runpy, sqlite3, sys
target, step = sys.argv[1:]
connect = sqlite3.connect

def stop(here):
    if here == step:
        os._exit(23)

class Stopped(sqlite3.Connection):
    def execute(self, sql, *args):
        stop("before statement")
        result = super().execute(sql, *args)
        stop("after statement")
        return result

    def __exit__(self, *args):
        result = super().__exit__(*args)
        stop("after commit")
        return result

sqlite3.connect = lambda *a, **kw: connect(*a, **kw, factory=Stopped)
link = os.link
def publish(*args):
    stop("before link")
    link(*args)
    stop("after link")
os.link = publish
sys.argv = [target] + (["--init-ledger"] if step in ("before statement", "before link", "after link") else [])
runpy.run_path(target, run_name="__main__")
"""


class Payroll(unittest.TestCase):
    writer: Path

    @classmethod
    def setUpClass(cls) -> None:
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.writer = Path(folder.name) / "send"
        subprocess.run(["go", "build", "-o", cls.writer, "."], cwd=HERE, check=True)

    def setUp(self) -> None:
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.sender = Path(folder.name) / "sender"
        self.reader = Path(folder.name) / "reader"
        self.sender.mkdir(mode=0o700)
        self.reader.mkdir(mode=0o700)
        self.sign = hfc.SigningKey.generate(SUITE)
        self.key = hfc.DecryptionKey.generate(SUITE)
        self.policy = hfc.Policy.new(hfc.Purpose("payroll", SUITE, (SUITE,), True))
        (self.sender / "sign").write_text(self.sign.secret_text())
        (self.sender / "decrypt.pub").write_text(self.key.public.to_text())
        (self.reader / "decrypt").write_text(self.key.secret_text())
        (self.reader / "sign.pub").write_text(self.sign.public.to_text())
        for side in (self.sender, self.reader):
            (side / "policy").write_text(self.policy.to_text())
        self.init()

    def init(self) -> None:
        subprocess.run(
            [sys.executable, HERE / "receive.py", "--init-ledger"],
            cwd=self.reader,
            capture_output=True,
            check=True,
        )

    def receive(self, data: bytes) -> str:
        result = subprocess.run(
            [sys.executable, HERE / "receive.py"],
            input=data,
            capture_output=True,
            cwd=self.reader,
        )
        if result.returncode == 0:
            self.assertEqual(result.stdout, b"accepted\n")
            return "accepted"
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        return result.stderr.decode().split()[0]

    def send(self, name: str, record: bytes) -> bytes:
        subprocess.run([self.writer, name], input=record, cwd=self.sender, check=True)
        return (self.sender / name).read_bytes()

    def rows(self) -> list[tuple[int, int]]:
        with closing(sqlite3.connect(self.reader / "ledger.db")) as db:
            return db.execute(
                "SELECT batch, cents FROM payroll ORDER BY batch"
            ).fetchall()

    def test_replay(self) -> None:
        first = self.send("one", b"17 900\n")
        second = self.send("two", b"17 900\n")
        self.assertNotEqual(first, second)
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(
                pool.map(self.receive, [first, second]), ["accepted", "replay"]
            )
        self.assertEqual(self.receive(first), "replay")
        self.assertEqual(self.receive(self.send("changed", b"17 800\n")), "replay")
        self.assertEqual(self.receive(self.send("next", b"18 900\n")), "accepted")
        self.assertEqual(self.rows(), [(17, 900), (18, 900)])

    def interrupt(self, step: str, data: bytes = b"") -> None:
        stopped = subprocess.run(
            [sys.executable, "-c", INTERRUPT, HERE / "receive.py", step],
            input=data,
            capture_output=True,
            cwd=self.reader,
        )
        self.assertEqual(stopped.returncode, 23, stopped.stderr)

    def test_interrupted_initialization(self) -> None:
        (self.reader / "ledger.db").unlink()
        for step in ("before statement", "before link"):
            self.interrupt(step)
            self.assertFalse((self.reader / "ledger.db").exists())
        self.interrupt("after link")
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.receive(self.send("first", b"17 900\n")), "accepted")
        with self.assertRaises(subprocess.CalledProcessError):
            self.init()
        self.assertEqual(self.rows(), [(17, 900)])

    def test_interrupted_delivery(self) -> None:
        first = self.send("first", b"17 900\n")
        second = self.send("second", b"18 905\n")
        self.interrupt("after statement", first)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.receive(first), "accepted")
        self.interrupt("after commit", second)
        self.assertEqual(self.receive(second), "replay")
        self.assertEqual(self.rows(), [(17, 900), (18, 905)])

    def test_reader_refusals(self) -> None:
        good = self.send("batch", b"1 2\n")
        self.assertEqual(self.receive(b"garbage"), "bad-file")
        self.assertEqual(self.receive(bytes(200_000)), "too-large")
        self.assertEqual(self.receive(good[:-1] + bytes([good[-1] ^ 1])), "failed")
        for plain in (b"01 2\n", b"1 2\n3 4\n", b"0 2\n", b"1 -2\n"):
            malformed = hfc.seal(
                plain,
                policy=self.policy,
                purpose="payroll",
                recipients=[self.key.public],
                signing_key=self.sign,
            )
            self.assertEqual(self.receive(malformed), "invalid")
        for name, value, reason in (
            ("decrypt", "wrong", "bad-key"),
            ("policy", "wrong", "bad-policy"),
            ("decrypt", hfc.DecryptionKey.generate(SUITE).secret_text(), "no-key"),
            (
                "sign.pub",
                hfc.SigningKey.generate(SUITE).public.to_text(),
                "not-allowed",
            ),
            (
                "policy",
                self.policy.to_text().replace("signed=yes", "signed=no"),
                "bad-argument",
            ),
        ):
            path = self.reader / name
            original = path.read_bytes()
            path.write_text(value)
            self.assertEqual(self.receive(good), reason)
            path.write_bytes(original)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.receive(good), "accepted")

    def test_ledger_loss(self) -> None:
        data = self.send("file", b"12 15\n")
        self.assertEqual(self.receive(data), "accepted")
        with self.assertRaises(subprocess.CalledProcessError):
            self.init()
        self.assertEqual(self.receive(data), "replay")
        ledger = self.reader / "ledger.db"
        ledger.rename(self.reader / "saved")
        self.assertEqual(self.receive(data), "storage")
        self.assertFalse(ledger.exists())

    def test_writer_refusals(self) -> None:
        original = self.send("exists", b"1 12\n")
        for name, record, reason in (
            ("exists", b"1 14\n", b"storage"),
            ("absent", b"01 14\n", b"invalid"),
            ("absent", b"1 14\n1 14\n", b"invalid"),
            ("absent", b"x" * 100, b"too-large"),
        ):
            result = subprocess.run(
                [self.writer, name], input=record, cwd=self.sender, capture_output=True
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr.split()[0], reason)
        self.assertEqual((self.sender / "exists").read_bytes(), original)
        self.assertFalse((self.sender / "absent").exists())


if __name__ == "__main__":
    unittest.main()
