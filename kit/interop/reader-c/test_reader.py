# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Exercise the command line with the public fixtures, including its output on failure."""

import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

READER, VECTORS = sys.argv[1:]
with open(VECTORS, encoding="utf-8") as source:
    vectors = json.load(source)
samples = {c["id"]: c for c in vectors["open_cases"]}


def run(*args, data=None):
    return subprocess.run([READER, *args], input=data, capture_output=True)


def pack(data):
    return struct.pack(">I", len(data)) + data


def frame(*fields):
    return pack(struct.pack(">I", len(fields)) + b"".join(pack(f) for f in fields))


class ReaderTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def fixture(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def example(self, name):
        c = samples[name]
        self.data = base64.b64decode(c["file"])
        self.key = vectors["keys"][c["key"]].encode()
        self.policy = vectors["policies"][c["policy"]].encode()
        self.args = [
            "open", "--in", self.fixture("input", self.data),
            "--key", self.fixture("secret", self.key),
            "--purpose", c["purpose"], "--policy", self.fixture("policy", self.policy),
            "--now", str(c["now"]),
        ]
        for i, signer in enumerate(c["signers"]):
            self.args.extend(["--trust", self.fixture(f"trust{i}", vectors["keys"][signer].encode())])
        if c["result"] != "ok":
            return c["result"]
        return f"ok {c['plaintext_length']} {c['plaintext_sha256']}"

    def check_open(self, want, *extra, code=None):
        p = run(*self.args, *extra)
        self.assertEqual(p.returncode, int(not want.startswith("ok ")) if code is None else code)
        self.assertEqual(p.stdout, (want + "\n").encode())
        self.assertEqual(p.stderr, b"")

    def test_signed_and_unsigned(self):
        for suite in (1, 2, 3):
            self.check_open(self.example(f"s{suite}-unsigned-0"), "--max-plaintext", "0")
            self.check_open(self.example(f"s{suite}-signed-three-recipients"))
            self.check_open(self.example(f"s{suite}-two-recipients-neither"))
        self.check_open(self.example("s1-64-recipients"))

    def test_trust(self):
        want = self.example("s2-signed-1")
        self.check_open(want, "--trust", self.root / "trust0")
        self.check_open("bad-key", "--trust", self.root / "secret")
        del self.args[-2:]
        self.check_open("not-allowed")

    def test_trust_without_a_check(self):
        want = self.example("s1-unsigned-1")
        self.check_open(want)
        self.fixture("trust", vectors["keys"][samples["s1-signed-1"]["signers"][0]].encode())
        self.fixture("input", b"not even a file")
        self.check_open("bad-argument", "--trust", self.root / "trust", code=1)

    def test_trust_before_file_limit(self):
        self.example("s1-unsigned-0")
        self.fixture("input", bytes(131101))
        trust = self.fixture("trust", vectors["keys"]["s1-signer-pub"].encode())
        self.check_open("bad-argument", "--max-plaintext", "0", "--trust", trust)
        self.args[self.args.index("--purpose") + 1] = "absent"
        self.check_open("too-large", "--max-plaintext", "0", "--trust", trust)

    def test_unfinished_policy_does_not_select_a_rule(self):
        self.example("s1-unsigned-1")
        self.fixture("policy", self.policy + b"\ninvalid\n")
        trust = self.fixture("trust", vectors["keys"]["s1-signer-pub"].encode())
        self.check_open("bad-policy", "--trust", trust)
        self.fixture("input", b"")
        self.check_open("bad-file", "--trust", trust)

    def test_suite_before_id(self):
        # Reuse an existing ID from another suite. This tests the suite
        # decision independently of the suite bytes in the ID hash.
        self.example("s1-signed-1")
        other = base64.b64decode(samples["s2-signed-1"]["file"])
        signer = 56 + self.data[54]
        foreign = 56 + other[54]
        self.fixture("trust0", vectors["keys"]["s2-signer-pub"].encode())
        self.fixture("input", self.data[:signer] + other[foreign:foreign + 32] +
                     self.data[signer + 32:])
        self.check_open("not-allowed")

        self.example("s1-unsigned-1")
        other = base64.b64decode(samples["s2-unsigned-1"]["file"])
        entry = 58 + self.data[54]
        foreign = 58 + other[54]
        self.fixture("secret", vectors["keys"]["s2-alice"].encode())
        self.fixture("input", self.data[:entry] + other[foreign:foreign + 32] +
                     self.data[entry + 32:])
        self.check_open("no-key")

    def test_policy_labels(self):
        self.example("s1-unsigned-1")
        for word in (b"id ", b"version ", b"purpose ", b"write=", b"read=", b"signed=",
                     b"min-version="):
            with self.subTest(word=word):
                # Keep the field width and the value intact.
                self.assertIn(word, self.policy)
                self.fixture("policy", self.policy.replace(word, b"X" + word[1:]))
                self.check_open("bad-policy")

    def test_final_record(self):
        want = self.example("s1-unsigned-65537")
        self.check_open(want, "--max-plaintext", "65537")
        self.check_open("too-large", "--max-plaintext", "65536")
        self.fixture("input", self.data[:-1] + bytes([self.data[-1] ^ 1]))
        self.check_open("failed")

    def test_size_first(self):
        self.example("s1-unsigned-0")
        self.fixture("input", bytes(131100))
        self.check_open("bad-file", "--max-plaintext", "0")
        self.fixture("input", bytes(131101))
        self.check_open("too-large", "--max-plaintext", "0")

    def test_clock_and_arguments(self):
        want = self.example("s1-time-300-ahead")
        self.check_open(want, "--max-plaintext", str(1 << 32))
        self.check_open("bad-argument", "--max-plaintext", str((1 << 32) + 1), code=2)
        self.args[-1] = str(int(self.args[-1]) - 1)
        self.check_open("not-allowed")
        for bad in ("", "0", "-1", "1x", "9007199254740992", "18446744073709551617"):
            self.args[-1] = bad
            self.check_open("bad-argument", code=2)
        self.assertEqual(run("open").returncode, 2)
        self.assertEqual(run(*self.args, "--key", "duplicate").returncode, 2)
        self.assertEqual(run(*self.args, "--trust").returncode, 2)

    def test_regular_files_and_known_options(self):
        self.example("s1-unsigned-0")
        self.assertEqual(run(*self.args, "--other", "0").returncode, 2)
        self.args[2] = "/dev/null"
        self.check_open("bad-argument")

    def test_file_text(self):
        want = self.example("s3-signed-1")
        self.fixture("secret", b"# \xf0\x90\x80\x80\r\n" + self.key + b"\r\n")
        self.check_open(want)
        for invalid in (b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xf0\x9f", b"\r"):
            self.fixture("policy", b"# " + invalid + b"\n" + self.policy)
            self.check_open("bad-policy")
        self.fixture("policy", self.policy + b"#" * 65537)
        self.check_open("bad-policy")
        self.fixture("policy", self.policy)
        for invalid in (b"# \xff\n" + self.key, self.key + b"\r", self.key + b"\n" + self.key):
            self.fixture("secret", invalid)
            self.check_open("bad-key")

    def test_disagreements(self):
        # A changed expectation in each family should produce its own line.
        v = dict(vectors)
        key = dict(v["key_cases"][0], key_id="00" * 32)
        policy = dict(v["policy_cases"][0], valid=False)
        derives = [dict(c) for c in v["derive_cases"][:3]]
        for c in derives:
            field = {"file-keys": "payload_key", "unwrap": "file_key", "signed-message": "message"}
            c[field[c["kind"]]] = "01"
        opened = dict(samples["s1-signed-1"], plaintext_length=2)
        v.update(key_cases=[key], policy_cases=[policy], derive_cases=derives, open_cases=[opened])
        path = self.fixture("changed.json", json.dumps(v).encode())
        p = run("vectors", path)
        self.assertEqual(p.returncode, 1)
        lines = p.stdout.decode().splitlines()
        self.assertEqual(lines[-1], "6 cases, 6 disagreements")
        self.assertEqual([line.split()[0] for line in lines[:-1]],
                         [c["id"] for c in [key, policy, *derives, opened]])
        self.assertEqual(p.stderr, b"")
        self.assertNotIn(vectors["keys"]["s1-alice"].encode(), p.stdout)

    def test_vectors_use_selected_python(self):
        # A POSIX host can have python3.12 without a usable python3 command.
        other = self.fixture("python3", b"#!/bin/sh\nexit 42\n")
        other.chmod(0o700)
        path = os.pathsep.join([str(self.root.resolve()), os.environ["PATH"]])
        env = dict(os.environ, PATH=path, PYTHON=sys.executable)
        p = subprocess.run([READER, "vectors", VECTORS], capture_output=True, env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(b"0 disagreements", p.stdout)

    def test_incomplete_inputs(self):
        for raw in (b"\0", b"\0\0\0\x04", pack(b"\xff" * 4), frame(), frame(b"policy"),
                    pack(struct.pack(">II", 1, 2)), pack(frame(b"policy", b"")[4:] + b"x"),
                    pack(struct.pack(">I", 2) + pack(b"policy")),
                    pack(struct.pack(">I", 2) + pack(b"policy") + b"\0"),
                    pack(struct.pack(">I", 2) + pack(b"policy") + struct.pack(">I", 1))):
            p = run("--cases", data=raw)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b"", b""))
        self.assertNotEqual(run("vectors", self.root / "missing").returncode, 0)
        self.assertNotEqual(run("vectors", self.fixture("bad.json", b"{")).returncode, 0)

    def test_case_shapes(self):
        suite = b"hybrid-x25519"
        for fields in ((b"key", b"", b"", b""), (b"policy", b"", b""),
                       (b"open", b"", b"", b"", b"", b"1"),
                       (b"file-keys", suite, *([b""] * 6)),
                       (b"unwrap", suite, *([b""] * 5)),
                       (b"signed-message", suite, bytes(64), b"", b""),
                       (b"signed-message", suite, bytes(65), b"")):
            with self.subTest(operation=fields[0]):
                p = run("--cases", data=frame(*fields))
                self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b"", b""))

    def test_case_arguments(self):
        for now, limit in ((b"1", b""), (b"", b"1"), (b"0", b"1"), (b"1", b"4294967297")):
            p = run("--cases", data=frame(b"open", b"", b"", b"", b"", now, limit))
            self.assertEqual((p.returncode, p.stdout, p.stderr), (0, b"bad-argument\n", b""))

    def test_public_fixture_metadata(self):
        # Keep the compared bytes equal so a byte mismatch cannot hide a
        # missing comparison of key role or suite in the vector adapter.
        def public(name, suite, width):
            raw = base64.urlsafe_b64decode(vectors["keys"][name].split(".")[-1] + "==")
            key = raw[:-4][:width].ljust(width, b"\0")
            prefix = b"hfc0.public-verification." + suite + b"."
            check = hashlib.sha256(prefix + key).digest()[:4]
            return prefix + base64.urlsafe_b64encode(key + check).rstrip(b"=")

        kind = public("s1-alice-pub", b"hybrid-x25519", 1984)
        suite = public("s2-signer-pub", b"pure-1024", 2592)
        data = frame(b"key", kind, b"") + frame(b"key", suite, b"")
        data += frame(b"key", vectors["keys"]["s1-alice"].encode(), kind)
        data += frame(b"key", vectors["keys"]["s2-signer"].encode(), suite)
        p = run("--cases", data=data)
        self.assertEqual((p.returncode, p.stderr), (0, b""))
        first, second, *rest = p.stdout.splitlines()
        self.assertTrue(first.startswith(b"valid public-verification hybrid-x25519 "))
        self.assertTrue(second.startswith(b"valid public-verification pure-1024 "))
        self.assertEqual(rest, [b"valid with different public key"] * 2)

    def test_fixture_comparisons(self):
        cases = {c["id"]: c for c in vectors["derive_cases"]}
        f = cases["s1-file-keys"]
        fields = [bytes.fromhex(f[k]) for k in
                  ("file_key", "header", "header_key", "tag", "payload_key")]
        data = bytearray()
        for pos in (0, 2, 3):
            changed = fields.copy()
            changed[pos] += b"x"
            data.extend(frame(b"file-keys", f["suite"].encode(), *changed))
        u = cases["s1-unwrap"]
        data.extend(frame(b"unwrap", b"pure-1024", vectors["keys"][u["key"]].encode(),
                          *(bytes.fromhex(u[k]) for k in ("enc", "wrapped", "file_key"))))
        for key in ("s1-bob-pub", "s2-alice-pub", "s1-signer-pub"):
            data.extend(frame(b"key", vectors["keys"]["s1-alice"].encode(),
                              vectors["keys"][key].encode()))
        p = run("--cases", data=data)
        self.assertEqual((p.returncode, p.stderr), (0, b""))
        self.assertEqual(p.stdout, b"derivation failed\nheader_key differs\ntag differs\n"
                         b"unwrap failed\n" + 3 * b"valid with different public key\n")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
