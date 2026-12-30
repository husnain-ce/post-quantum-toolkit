# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The command should read only one byte beyond its allowance."""

import io
import unittest
from pathlib import Path
from unittest.mock import patch

from hybrid_file_crypto import cli


class _Stream(io.BytesIO):
    def close(self) -> None:
        self.consumed = self.tell()
        super().close()


class ReadLimit(unittest.TestCase):
    def test_text(self) -> None:
        size = 1 << 20
        for option in ("--key", "--trust", "--to", "--sign", "--policy"):
            stream = _Stream(bytes(size + 10))
            with (
                self.subTest(option=option),
                patch.object(Path, "open", return_value=stream),
                self.assertRaisesRegex(cli._CannotUse, "1 MiB"),
            ):
                cli._load(Path("key"), option)
            self.assertEqual(stream.consumed, size + 1)
        with patch.object(Path, "open", return_value=io.BytesIO(bytes(size))):
            self.assertEqual(len(cli._load(Path("key"), "--key")), size)

    def test_content(self) -> None:
        self.assertEqual(cli._READ_LIMIT, (256 << 20) + 28 * 4096 + 131072)
        for option in ("--in", "FILE"):
            stream = _Stream(bytes(70000))
            with (
                patch.object(cli, "_READ_LIMIT", 65537),
                patch.object(Path, "open", return_value=stream),
                self.assertRaisesRegex(cli._CannotUse, "over the limit"),
            ):
                cli._load(Path("content"), option)
            self.assertEqual(stream.consumed, 65538)

    def test_file_limit(self) -> None:
        import hybrid_file_crypto as hfc

        self.assertEqual(hfc.file_limit(0), 28 + 131072)
        with self.assertRaises(hfc.HybridFileError) as error:
            hfc.file_limit(-1)
        self.assertEqual(error.exception.kind, hfc.ErrorKind.BAD_ARGUMENT)

    def test_pasted_argument(self) -> None:
        for marker in ("secret-signing.", "secret-decryption."):
            for arg in ("--unknown-" + marker, marker, "--key=" + marker):
                with (
                    self.subTest(marker=marker, option=arg.startswith("-")),
                    patch("sys.stderr", new_callable=io.StringIO) as text,
                ):
                    with self.assertRaises(SystemExit) as stop:
                        cli.main(["inspect", arg + "private-part"])
                    self.assertEqual(stop.exception.code, 2)
                    self.assertNotIn("private-part", text.getvalue())
                    self.assertIn("shell history", text.getvalue())

    def test_size_advice(self) -> None:
        with (
            patch.object(Path, "open", return_value=io.BytesIO(b"ab")),
            patch("sys.stderr", new_callable=io.StringIO) as text,
            patch.object(cli.hfc, "inspect", side_effect=lambda _: cli.hfc.envelope._too_large()),
        ):
            self.assertEqual(cli.main(["inspect", "file"]), 1)
            self.assertRegex(text.getvalue(), "256 MiB.*library")
            self.assertNotIn("max_plaintext", text.getvalue())
