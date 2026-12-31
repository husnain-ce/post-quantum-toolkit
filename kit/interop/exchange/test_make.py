# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the Make recipes without building any of the programs."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]


class Recipes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="kit with spaces ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        shutil.copy(KIT / "Makefile", self.root)
        for name in (
            "typescript",
            "interop/reader-c",
            "interop/agree",
            "interop/exchange",
        ):
            (self.root / name).mkdir(parents=True)
        reader = KIT / "interop/reader-c"
        for source in (
            reader / "Makefile",
            reader / "openssl.mk",
            *reader.glob("*.[ch]"),
        ):
            shutil.copy(source, self.root / "interop/reader-c")
        self.python = self.root / "my python"
        self.python.symlink_to(sys.executable)

    def make(self, *args):
        env = os.environ.copy()
        env["CDPATH"] = str(self.root / "another")
        for name in (
            "OPENSSL",
            "OPENSSL_LIBDIR",
            "MAKEFLAGS",
            "MAKELEVEL",
            "MFLAGS",
            "MAKEOVERRIDES",
        ):
            env.pop(name, None)
        return subprocess.run(
            [os.environ.get("MAKE", "make"), f"PYTHON={self.python}", *args],
            cwd=self.root,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
        )

    def test_portable_compiles_tests_without_running_them(self):
        (self.root / "go").mkdir()
        shutil.copy(KIT / "go/Makefile", self.root / "go")
        go = self.root / "my go"
        go.write_text(
            '#!/bin/sh\necho "$GOOS/$GOARCH $CGO_ENABLED ${PWD##*/} $*"\n',
            encoding="ascii",
        )
        go.chmod(0o700)
        result = self.make("portable", f"GO={go}")
        self.assertEqual(result.returncode, 0, result.stdout)
        for system in ("linux/amd64", "linux/arm64", "windows/amd64", "solaris/amd64", "illumos/amd64"):
            for module in ("go", "interop/agree/go", "interop/model/go", "measure", "examples"):
                target = f"{system} 0 "
                if module == "go":
                    target += "go "
                else:
                    target += f"{self.root.name} -C {module} "
                for command in ("build", "vet", "test -c -o /dev/null"):
                    self.assertIn(target + command, result.stdout)
        self.assertNotIn(" test ./...", result.stdout)

    def test_exchange_arguments(self):
        (self.root / "interop/exchange/check_python.py").write_text(
            "from pathlib import Path\nPath('python-checked').touch()\n",
            encoding="ascii",
        )
        node = self.root / "my node"
        node.write_text(
            '#!/bin/sh\n[ "$2" = "interop/exchange/check_node.mjs" ] && touch node-checked\n',
            encoding="ascii",
        )
        node.chmod(0o700)
        (self.root / "typescript/Makefile").write_text(
            "build:\n\t@:\n", encoding="ascii"
        )
        stub = self.root / "interop/exchange.py"
        stub.write_text(
            "import os, pathlib, shlex\n"
            "assert os.environ['CARGO'] == 'my cargo'\n"
            "node, flag, script = shlex.split(os.environ['HFC_TS'])\n"
            "assert pathlib.Path(node).samefile('my node')\n"
            "assert pathlib.Path('python-checked').exists() and pathlib.Path('node-checked').exists()\n"
            "assert pathlib.Path(script).resolve() == pathlib.Path('typescript/dist/cli.js').resolve()\n",
            encoding="ascii",
        )
        shutil.copy(stub, self.root / "interop/command_edges.py")
        result = self.make("exchange", f"NODE={node}", "CARGO=my cargo")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_comparisons_keep_node_and_library_paths(self):
        (self.root / "another/interop/agree").mkdir(parents=True)
        node = self.root / "my node"
        node.write_text(
            '#!/bin/sh\n[ "$*" = "-p process.execPath" ] || exit 1\n'
            'echo "$PWD/my node"\n',
            encoding="ascii",
        )
        node.chmod(0o700)
        (self.root / "interop/agree/agree.py").write_text(
            "import os, pathlib\n"
            "assert pathlib.Path(os.environ['NODE']).samefile('../../my node')\n"
            "assert os.environ['CARGO'] == 'my cargo'\n"
            "assert os.environ['OPENSSL'] == '/my ssl'\n"
            "assert os.environ['OPENSSL_LIBDIR'] == '/my ssl/lib/64'\n",
            encoding="ascii",
        )
        (self.root / "interop/model").mkdir()
        (self.root / "interop/model/Makefile").write_text(
            'check:\n\t@"$(PYTHON)" -B ../agree/agree.py\n', encoding="ascii"
        )
        for target in ("agree", "model"):
            result = self.make(
                target,
                "NODE=./my node",
                "CARGO=my cargo",
                "OPENSSL=/my ssl",
                "OPENSSL_LIBDIR=/my ssl/lib/64",
            )
            self.assertEqual(result.returncode, 0, result.stdout)

    def test_openssl_discovery_and_override(self):
        (self.root / "interop/reader-c/Makefile").write_text(
            'check:\n\t@echo "prefix=$(OPENSSL) lib=$(OPENSSL_LIBDIR)"\n',
            encoding="ascii",
        )
        config = self.root / "pkg config"
        config.write_text(
            '#!/bin/sh\ncase "$*" in\n'
            '  "--atleast-version=3.5 libcrypto") exit 0 ;;\n'
            '  "--variable=prefix libcrypto") echo "/from pkg config" ;;\n'
            '  "--variable=libdir libcrypto") echo "/from pkg config/lib/amd64" ;;\n'
            "  *) exit 1 ;;\nesac\n",
            encoding="ascii",
        )
        config.chmod(0o700)
        result = self.make("reader", f"PKG_CONFIG={config}")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(
            "prefix=/from pkg config lib=/from pkg config/lib/amd64", result.stdout
        )
        result = self.make("reader", "PKG_CONFIG=false")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("OpenSSL 3.5", result.stdout)
        result = self.make("reader", "PKG_CONFIG=false", "OPENSSL=/my ssl")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("prefix=/my ssl lib=/my ssl/lib", result.stdout)

    def test_reader_accepts_compiler_and_linker_options(self):
        result = self.make(
            "-C",
            "interop/reader-c",
            "-n",
            "reader",
            "CC=gcc",
            "CFLAGS=-m64",
            "CPPFLAGS=-DTEST",
            "LDFLAGS=-Wl,-R,/ssl/lib/64",
            "OPENSSL=/ssl",
            "OPENSSL_LIBDIR=/ssl/lib/64",
            "PKG_CONFIG=false",
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        for flag in (
            "gcc",
            "-std=c11",
            "-DTEST",
            "-D_POSIX_C_SOURCE=200809L",
            "-D_FILE_OFFSET_BITS=64",
            "-m64",
            '-I"/ssl/include"',
            "-Wl,-R,/ssl/lib/64",
            '-L"/ssl/lib/64"',
            "-lcrypto",
        ):
            self.assertIn(flag, result.stdout)

    def test_reader_tells_windows_users_what_is_missing(self):
        for args in ((), ("-C", "interop/reader-c")):
            result = self.make(*args, "reader", "OS=Windows_NT", "PKG_CONFIG=false")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("The C reader requires a POSIX host.", result.stdout)


if __name__ == "__main__":
    unittest.main()
