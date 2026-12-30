# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The command line, run the way a person runs it."""

import contextlib
import errno
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PureWindowsPath
from unittest import mock

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mlkem

import hybrid_file_crypto as hfc
from hybrid_file_crypto import cli, output

from .support import SUITES, KitTestCase


class CommandLine(KitTestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.printed = ""

    def path(self, name: str) -> str:
        return str(self.folder / name)

    def run_command(self, *arguments: str) -> int:
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            try:
                code = cli.main(arguments)
            except SystemExit as stop:
                code = int(stop.code or 0)
        self.printed = text.getvalue()
        return code

    def succeed(self, *arguments: str) -> None:
        self.assertEqual(self.run_command(*arguments), 0, self.printed)

    def prepare(self, suite: str, signed: bool = True) -> None:
        self.succeed("keygen", "encryption", "--suite", suite, "--out", self.path("bob"))
        self.succeed("keygen", "signing", "--suite", suite, "--out", self.path("ann"))
        options = ["--purpose", "archive", "--suite", suite, "--out", self.path("policy")]
        self.succeed("policy", *options, *(["--signed"] if signed else []))
        (self.folder / "plain").write_bytes(b"hello\r\n\0")

    def seal(self, out: str = "sealed", *more: str) -> list[str]:
        return [
            "seal", "--policy", self.path("policy"), "--purpose", "archive",
            "--to", self.path("bob.pub"), "--in", self.path("plain"), "--out", self.path(out),
            *more,
        ]  # fmt: skip

    def open(self, out: str = "opened", *more: str) -> list[str]:
        return [
            "open", "--policy", self.path("policy"), "--purpose", "archive",
            "--key", self.path("bob"), "--in", self.path("sealed"), "--out", self.path(out),
            *more,
        ]  # fmt: skip

    def test_every_suite(self) -> None:
        for suite in SUITES:
            with self.subTest(suite=suite):
                self.setUp()
                self.prepare(suite)
                self.succeed(*self.seal("sealed", "--sign", self.path("ann")))
                self.succeed(*self.open("opened", "--trust", self.path("ann.pub")))
                self.assertEqual((self.folder / "opened").read_bytes(), b"hello\r\n\0")

    def test_inspect_says_unverified(self) -> None:
        self.prepare("hybrid-x25519", signed=False)
        self.succeed(*self.seal())
        self.succeed("inspect", self.path("sealed"))
        self.assertIn("Nothing below has been verified", self.printed)
        recipient = hfc.EncryptionKey.parse((self.folder / "bob.pub").read_bytes())
        for expected in ("hybrid-x25519", "archive", "not signed", recipient.id.hex()):
            self.assertIn(expected, self.printed)

    def test_trust_without_a_signature(self) -> None:
        self.prepare("pure-1024", signed=False)
        self.succeed(*self.seal())
        self.assertEqual(self.run_command(*self.open("opened", "--trust", self.path("ann.pub"))), 2)
        self.assertIn("bad-argument", self.printed)
        self.assertFalse((self.folder / "opened").exists())

    def test_readable_secret_key(self) -> None:
        if os.name != "posix":
            self.skipTest("Windows has no such permission bits")
        self.prepare("pure-1024")
        self.succeed(*self.seal("sealed", "--sign", self.path("ann")))
        self.assertEqual(self.printed, "")
        for name, mode, arguments in (
            ("ann", 0o644, self.seal("again", "--sign", self.path("ann"))),
            ("bob", 0o622, self.open("opened", "--trust", self.path("ann.pub"))),
        ):
            os.chmod(self.path(name), mode)
            self.succeed(*arguments)
            self.assertIn("Other users can read or change the secret key", self.printed)
            self.assertNotIn(self.path(name), self.printed)

    def test_permissions(self) -> None:
        if os.name != "posix":
            self.skipTest("Windows has no such permission bits")
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        self.prepare("pure-1024", signed=False)
        self.succeed(*self.seal())
        self.succeed(*self.open())
        for name, mode in (("bob", 0o600), ("ann", 0o600), ("opened", 0o600), ("bob.pub", 0o644)):
            self.assertEqual(stat.S_IMODE((self.folder / name).stat().st_mode), mode, name)

    def test_missing_mlkem(self) -> None:
        with mock.patch.object(
            mlkem.MLKEM1024PrivateKey, "from_seed_bytes", side_effect=UnsupportedAlgorithm("detail")
        ):
            # Programs can still handle the original exception.
            with self.assertRaises(UnsupportedAlgorithm):
                hfc.DecryptionKey.generate("pure-1024")
            for suite in ("pure-1024", "hybrid-p384"):
                args = ["keygen", "encryption", "--suite", suite, "--out", self.path("key")]
                self.assertEqual(self.run_command(*args), 1)
                self.assertIn("ML-KEM", self.printed)
                self.assertNotIn("detail", self.printed)
                self.assertEqual(len(self.printed.splitlines()), 1)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_windows_file_names(self) -> None:
        path = Path(__file__).resolve().parents[2] / "vectors" / "windows-names.json"
        cases = json.loads(path.read_text(encoding="utf-8"))
        for name in cases["refuse"]:
            with self.subTest(name=name):
                with self.assertRaises(OSError) as result:
                    output.check_name(PureWindowsPath(name))
                self.assertEqual(result.exception.strerror, cases["message"])
        for name in cases["allow"]:
            output.check_name(PureWindowsPath(name))

    def test_binary_files_and_ascii_output(self) -> None:
        self.prepare("pure-1024", signed=False)
        policy = self.folder / "policy"
        original = policy.read_bytes()
        self.assertNotIn(b"\r", original)
        policy.write_bytes(original.replace(b"\n", b"\r\n"))
        self.assertEqual(self.run_command(*self.seal()), 1)
        self.assertIn("bad-policy", self.printed)
        policy.write_bytes(original)
        key = self.folder / "bob.pub"
        key.write_bytes(key.read_bytes().replace(b"\n", b"\r\n"))
        data = b"\x00\n\r\n\x1a\xff"
        (self.folder / "plain").write_bytes(data)
        self.succeed(*self.seal())
        self.succeed(*self.open())
        self.assertEqual((self.folder / "opened").read_bytes(), data)
        target = self.folder / "sealed \u2603"
        (self.folder / "sealed").rename(target)
        with (
            io.TextIOWrapper(io.BytesIO(), encoding="ascii") as out,
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(cli.main(["inspect", str(target)]), 0)

    def test_unusable_private_mode(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX modes only")
        previous = os.umask(0o600)
        self.addCleanup(os.umask, previous)
        args = ["keygen", "encryption", "--suite", "pure-1024", "--out", self.path("secret")]
        self.assertEqual(self.run_command(*args), 1)
        self.assertIn("0600", self.printed)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_nothing_is_overwritten(self) -> None:
        self.prepare("pure-1024", signed=False)
        self.succeed(*self.seal())
        for name, command in (
            ("policy", ["policy", "--purpose", "a", "--suite", "pure-1024"]),
            ("ann", ["keygen", "signing", "--suite", "pure-1024"]),
            ("bob", ["keygen", "encryption", "--suite", "pure-1024"]),
            ("sealed", self.seal()[:-2]),
            ("plain", self.open()[:-2]),
        ):
            before = (self.folder / name).read_bytes()
            self.assertEqual(self.run_command(*command, "--out", self.path(name)), 1)
            self.assertEqual((self.folder / name).read_bytes(), before)

    def test_failures_leave_nothing(self) -> None:
        self.prepare("pure-1024", signed=False)
        self.succeed(*self.seal())
        damaged = bytearray((self.folder / "sealed").read_bytes())
        damaged[-1] ^= 1
        (self.folder / "sealed").write_bytes(damaged)
        # The public file is in the way, so the secret one must go again.
        (self.folder / "eve.pub").touch()
        before = sorted(self.folder.iterdir())
        self.assertEqual(self.run_command(*self.open()), 1)
        self.assertIn("failed", self.printed)
        keygen = ["keygen", "signing", "--suite", "pure-1024", "--out", self.path("eve")]
        self.assertEqual(self.run_command(*keygen), 1)
        self.assertEqual(sorted(self.folder.iterdir()), before)

    def test_output_without_links(self) -> None:
        path = self.folder / "file"
        with mock.patch.object(os, "link", side_effect=PermissionError):
            output.write_all([(path, b"one", output.ORDINARY)])
            self.assertEqual(path.read_bytes(), b"one")
            # Another writer arrives after the first look at the name.
            with (
                mock.patch.object(os.path, "lexists", return_value=False),
                self.assertRaises(FileExistsError),
            ):
                output.write_all([(path, b"two", output.ORDINARY)])
        self.assertEqual(path.read_bytes(), b"one")
        self.assertEqual([entry.name for entry in self.folder.iterdir()], ["file"])

    def test_output_failure_without_links_leaves_nothing(self) -> None:
        if os.name != "posix":
            self.skipTest("Windows uses a non-replacing rename")
        with (
            mock.patch.object(os, "link", side_effect=PermissionError),
            mock.patch.object(os, "fsync", side_effect=[None, OSError("disk full")]),
            self.assertRaises(OSError),
        ):
            output.write_all([(self.folder / "file", b"one", output.PRIVATE)])
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_temporary_name_is_taken(self) -> None:
        other = self.folder / ".occupied.tmp"
        other.write_bytes(b"another writer")
        with mock.patch.object(output.uuid, "uuid4") as identifier:
            identifier.return_value.hex = "occupied"
            with self.assertRaises(FileExistsError):
                output.write_all([(self.folder / "file", b"one", output.PRIVATE)])
        self.assertEqual(other.read_bytes(), b"another writer")
        self.assertEqual(list(self.folder.iterdir()), [other])

    def test_link_io_error_is_reported(self) -> None:
        if os.name != "posix":
            self.skipTest("Windows uses a non-replacing rename")
        with (
            mock.patch.object(os, "link", side_effect=OSError(errno.EIO, "disk error")),
            self.assertRaisesRegex(OSError, "disk error"),
        ):
            output.write_all([(self.folder / "file", b"one", output.PRIVATE)])
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_wrong_use(self) -> None:
        for arguments in (
            [],
            ["unknown"],
            ["keygen", "encryption", "--suite", "pure-768", "--out", self.path("x")],
            ["seal", "--policy", self.path("policy")],
        ):
            self.assertEqual(self.run_command(*arguments), 2)

    def test_directory_as_key_name(self) -> None:
        code = self.run_command("keygen", "encryption", "--suite", SUITES[0], "--out", ".")
        self.assertEqual(code, 1)
        self.assertIn("--out", self.printed)

    def test_small_reads_do_not_reserve_the_file_limit(self) -> None:
        path = self.folder / "small"
        path.write_bytes(b"small")
        with self.allocates_less_than(1 << 20):
            self.assertEqual(cli._load(path, "--in"), b"small")

    def test_read_limit_includes_the_last_byte(self) -> None:
        path = self.folder / "input"
        value = b"a" * 65537
        path.write_bytes(value)
        with mock.patch.object(cli, "_READ_LIMIT", len(value)):
            self.assertEqual(cli._load(path, "--in"), value)
            path.write_bytes(value + b"b")
            self.assertEqual(self.run_command("inspect", str(path)), 1)
            self.assertIn("over the limit", self.printed)

    def test_pasted_keys_are_not_repeated(self) -> None:
        self.prepare("pure-1024", signed=False)
        self.succeed(*self.seal())
        secret = (self.folder / "bob").read_text(encoding="ascii").strip()
        for arguments, code in (
            (["open", secret], 2),
            ([secret], 2),
            ([secret if part == self.path("bob") else part for part in self.open()], 2),
            (["inspect", secret], 2),
            ([secret.removeprefix("hfc0.")], 2),
        ):
            self.assertEqual(self.run_command(*arguments), code)
            self.assertNotIn(secret[-40:], self.printed)

    def test_module_entry_point(self) -> None:
        environment = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
        for arguments, code in ((["--version"], 0), (["inspect", self.path("none")], 1), ([], 2)):
            result = subprocess.run(  # noqa: S603
                [sys.executable, "-m", "hybrid_file_crypto", *arguments],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
