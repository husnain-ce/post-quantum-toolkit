# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The example in the README is the one that runs, with the output it gives."""

import contextlib
import io
import os
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Readme(unittest.TestCase):
    def test_command_line(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        commands = [
            shlex.split(line)
            for line in readme.splitlines()
            if line.startswith("    python -m hybrid_file_crypto ")
        ]
        self.assertEqual(
            [args[3] for args in commands],
            ["keygen", "keygen", "policy", "seal", "open", "inspect"],
        )
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            self.assertIn('    echo "the minutes of the meeting" > minutes.txt', readme)
            (work / "minutes.txt").write_bytes(b"the minutes of the meeting\n")
            # A local cryptography build may also be on PYTHONPATH.
            paths = [str(ROOT / "src"), os.environ.get("PYTHONPATH", "")]
            env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, paths))}
            for args in commands:
                result = subprocess.run(  # noqa: S603
                    [sys.executable, *args[1:]], env=env, cwd=work, capture_output=True, text=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Nothing below has been verified", result.stdout)
            self.assertEqual(
                (work / "minutes.copy").read_bytes(), (work / "minutes.txt").read_bytes()
            )

    def test_example(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        example = ROOT / "examples" / "archive.py"
        code = example.read_text(encoding="utf-8")
        self.assertIn(code[code.index("import hybrid_file_crypto") :], readme)
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            runpy.run_path(str(example))
        self.assertIn(f"```text\n{printed.getvalue()}```", readme)
