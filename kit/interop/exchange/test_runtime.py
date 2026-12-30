# SPDX-License-Identifier: Apache-2.0 OR MIT
"""A missing provider should stop the exchange before it starts any workers."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class RuntimeChecks(unittest.TestCase):
    def refused(self, *args):
        result = subprocess.run(
            args, cwd=HERE, text=True, capture_output=True, timeout=30
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
        self.assertIn("ML-KEM", result.stderr)
        self.assertIn("ML-DSA", result.stderr)

    def test_missing_python_module(self):
        self.refused(
            sys.executable,
            "-B",
            "-c",
            "import runpy, sys\n"
            "sys.modules['cryptography.hazmat.primitives.hpke'] = None\n"
            "runpy.run_path('check_python.py', run_name='__main__')",
        )

    def test_python_provider_without_mlkem(self):
        self.refused(
            sys.executable,
            "-B",
            "-c",
            "import runpy, unittest.mock as mock\n"
            "from cryptography.exceptions import UnsupportedAlgorithm\n"
            "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
            "with mock.patch.object(mlkem.MLKEM1024PrivateKey, 'from_seed_bytes', "
            "side_effect=UnsupportedAlgorithm('provider detail')):\n"
            "    runpy.run_path('check_python.py', run_name='__main__')",
        )

    def test_node_without_webcrypto(self):
        self.refused(
            os.environ.get("NODE", "node"),
            "--disable-warning=ExperimentalWarning",
            "--input-type=module",
            "-e",
            "Object.defineProperty(globalThis, 'crypto', {value: undefined});"
            "await import('./check_node.mjs');",
        )


if __name__ == "__main__":
    unittest.main()
