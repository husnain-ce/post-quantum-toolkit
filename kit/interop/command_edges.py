# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check ten boundaries through the same four commands as exchange.py."""

import tempfile
import unittest
from pathlib import Path

import exchange

SUITE = "hybrid-x25519"


class Commands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory(prefix="hfc-commands-")
        cls.addClassCleanup(work.cleanup)
        cls.folder = Path(work.name)
        cls.tools = exchange.programs(cls.folder, rust=True)
        cls.key = cls.folder / "reader"
        cls.policy = cls.folder / "policy"
        go = cls.tools["go"]
        exchange.must(go, "keygen", "encryption", "--suite", SUITE, "--out", cls.key)
        exchange.must(go, "policy", "--purpose", "z", "--suite", SUITE, "--out", cls.policy)
        cls.public = cls.key.with_suffix(".pub")
        cls.text = cls.policy.read_bytes()
        cls.line = cls.text.splitlines(keepends=True)[-1]

    def run_all(self, want, *args, plain=None):
        # Compare each exit and directory against an independent expectation.
        # A unanimous mistake must fail too. Never print key data on failure.
        for name, tool in self.tools.items():
            with self.subTest(language=name), tempfile.TemporaryDirectory(dir=self.folder) as path:
                dest = Path(path) / "result"
                code, _ = exchange.run(tool, *args, "--out", dest)
                self.assertEqual(code, want)
                self.assertEqual(list(Path(path).iterdir()), [] if want else [dest])
                if not want and plain is not None:
                    self.assertEqual(dest.read_bytes(), plain)

    def seal(self, want, *, policy=None, key=None, recipients=None):
        doc, pub, src = (self.folder / name for name in ("rules", "public", "input"))
        doc.write_bytes(self.text if policy is None else policy)
        pub.write_bytes(self.public.read_bytes() if key is None else key)
        src.write_bytes(b"a")
        targets = [arg for item in recipients or [pub] for arg in ("--to", item)]
        self.run_all(want, "seal", "--policy", doc, "--purpose", "z", *targets, "--in", src)

    def test_record_sizes(self):
        for size in (0, 65535, 65536, 65537):
            with self.subTest(size=size):
                src, sealed = self.folder / "input", self.folder / f"sealed-{size}"
                data = b"x" * size
                src.write_bytes(data)
                common = ["--policy", self.policy, "--purpose", "z", "--in"]
                exchange.must(
                    self.tools["go"], "seal", *common, src, "--to", self.public, "--out", sealed
                )
                self.run_all(0, "open", *common, sealed, "--key", self.key, plain=data)

    def test_policy_bytes(self):
        exact = self.text + b"#".ljust(65536 - len(self.text), b"x")
        self.seal(0, policy=exact)
        self.seal(1, policy=exact + b"\n")

    def test_key_bytes(self):
        key = self.public.read_bytes()
        exact = b"#".ljust((1 << 20) - len(key) - 1, b"x") + b"\n" + key
        self.seal(0, key=exact)
        self.seal(1, key=exact + b"\n")

    def test_purpose_lines(self):
        # Purpose lines need unique names. They need not be sorted.
        self.seal(0, policy=self.text + self.line.replace(b"purpose z ", b"purpose a "))
        self.seal(1, policy=self.text + self.line)

    def test_read_order(self):
        for order, want in (
            ("hybrid-x25519,pure-1024", 0),
            ("pure-1024,hybrid-x25519", 1),
            ("hybrid-x25519,hybrid-x25519", 1),
        ):
            with self.subTest(order=order):
                self.seal(
                    want, policy=self.text.replace(b"read=hybrid-x25519", b"read=" + order.encode())
                )

    def test_key_encoding(self):
        key = self.public.read_bytes().rstrip(b"\n")
        self.seal(0, key=b"# note\r\n" + key + b"\r\n")
        for bad in (key + b"=", key + b"\r", b"# \xff\n" + key, b"\xef\xbb\xbf" + key):
            self.seal(1, key=bad)

    def test_purpose_name(self):
        for length, want in ((0, 2), (63, 0), (64, 2), (8192, 2)):
            with self.subTest(length=length):
                self.run_all(want, "policy", "--suite", SUITE, "--purpose", "x" * length)

    def test_policy_version(self):
        for version, want in ((0, 1), (2**53 - 1, 0), (2**53, 1)):
            with self.subTest(version=version):
                self.seal(
                    want, policy=self.text.replace(b"version 1", f"version {version}".encode())
                )

    def test_file_version(self):
        src, sealed = self.folder / "input", self.folder / "versioned"
        src.write_bytes(b"known")
        common = ["--policy", self.policy, "--purpose", "z"]
        exchange.must(
            self.tools["go"], "seal", *common, "--to", self.public, "--in", src, "--out", sealed
        )
        data = bytearray(sealed.read_bytes())
        self.assertEqual(data[:4], b"HFC\0")
        data[3] = 1
        sealed.write_bytes(data)
        self.run_all(1, "open", *common, "--key", self.key, "--in", sealed)
        for name, tool in self.tools.items():
            with self.subTest(language=name):
                self.assertEqual(exchange.run(tool, "inspect", sealed)[0], 1)

    def test_recipient_count(self):
        recipients = [self.public]
        for index in range(64):
            key = self.folder / f"other-{index}"
            exchange.must(self.tools["go"], "keygen", "encryption", "--suite", SUITE, "--out", key)
            recipients.append(key.with_suffix(".pub"))
        self.seal(0, recipients=recipients[:64])
        self.seal(2, recipients=recipients)


if __name__ == "__main__":
    unittest.main()
