# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the same argument lists with all three commands."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from hybrid_file_crypto import cli


class Commands(unittest.TestCase):
    def test_shared(self) -> None:
        path = Path(__file__).resolve().parents[2] / "vectors" / "command-cases.json"
        cases = json.loads(path.read_text(encoding="utf-8"))
        self.assertTrue(cases)
        for case in cases:
            out, err = io.StringIO(), io.StringIO()
            with (
                self.subTest(args=case["args"]),
                tempfile.TemporaryDirectory() as folder,
                contextlib.chdir(folder),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                try:
                    code = cli.main(case["args"])
                except SystemExit as stop:
                    code = stop.code
                self.assertEqual(code, case["exit"])
                self.assertEqual(bool(out.getvalue()), code == 0)
                self.assertEqual(bool(err.getvalue()), code != 0)
                self.assertEqual(list(Path(folder).iterdir()), [])
