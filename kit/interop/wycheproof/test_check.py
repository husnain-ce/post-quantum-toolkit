#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Does check.py notice a program that gives wrong answers?"""
import contextlib
import io
import sys
import unittest
from unittest import mock

import check

# Each program answers without looking at the question.
REFUSES = [sys.executable, "-c", "import sys\nfor _ in sys.stdin: print('refused')"]
ACCEPTS = [sys.executable, "-c", "import sys\nfor _ in sys.stdin: print('ok')"]
STOPS = [sys.executable, "-c", "print('ok')"]


class Runner(unittest.TestCase):
    def run_with(self, command):
        shown = io.StringIO()
        with mock.patch.object(check, "programs", lambda: {"python": command}), contextlib.redirect_stdout(shown):
            return check.main(), shown.getvalue()

    def test_programs_that_do_not_look(self):
        for command in (REFUSES, ACCEPTS):
            code, shown = self.run_with(command)
            self.assertEqual(code, 1)
            self.assertNotIn(" 0 wrong", shown)

    def test_missing_answers(self):
        with self.assertRaises(SystemExit):
            self.run_with(STOPS)

    def test_judge(self):
        self.assertIsNone(check.judge("ok 01", "ok 01", None))
        self.assertIsNone(check.judge("refused", "ok 01", "a rule of the format"))
        self.assertIsNone(check.judge("ok", check.EITHER, None))
        for answer, expected, reason in (
            ("ok 02", "ok 01", None),
            ("refused", "ok 01", None),
            ("ok", check.REFUSED, None),
            ("ok 01", "ok 01", "a rule of the format"),
        ):
            self.assertIsNotNone(check.judge(answer, expected, reason), (answer, expected, reason))

    def test_every_area_has_broken_input(self):
        """A collection without invalid cases would prove little."""
        refused = {area for area, _, _, expected, _ in check.cases(check.vectors()) if expected == check.REFUSED}
        self.assertLessEqual(
            {"ML-KEM-768", "ML-KEM-1024", "HPKE with ML-KEM-1024", "ML-DSA-65", "ML-DSA-87", "Ed25519",
             "ECDSA P-384", "ECDH P-384", "X25519", "AES-256-GCM"},
            refused,
        )


if __name__ == "__main__":
    unittest.main()
