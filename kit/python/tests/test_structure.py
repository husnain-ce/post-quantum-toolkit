# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The borders between the modules, and a few rules for every source file."""

import ast
import unittest
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "hybrid_file_crypto"

# "errors" and "common" are leaves that hold no logic of their own. "api" names
# the types of its arguments, which live in "keys" and "policy".
MAY_IMPORT = {
    "errors": set(),
    "common": set(),
    "format": {"common", "errors"},
    "suites": {"common", "errors"},
    "policy": {"suites", "common", "errors"},
    "keys": {"suites", "common", "errors"},
    "envelope": {"policy", "keys", "format", "suites", "errors"},
    "api": {"envelope", "keys", "policy", "common", "errors"},
    "output": set(),
    "cli": {"hybrid_file_crypto", "output"},
    "__main__": {"cli"},
    "__init__": {"api", "envelope", "keys", "policy", "errors"},
}
CRYPTOGRAPHY = {"cryptography", "hashlib", "hmac", "secrets", "random", "ssl"}
OUTSIDE = {"socket", "http", "urllib", "subprocess", "multiprocessing", "ctypes", "asyncio"}


def module_of(path: Path) -> str:
    return path.relative_to(PACKAGE).parts[0].removesuffix(".py")


def imports(path: Path) -> Iterator[str]:
    """The names that a file imports: siblings by module, others by package."""
    inside = path.parent != PACKAGE
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if inside and node.level == 1:
                continue
            # The public package re-exports the vendor exception by name.
            if (
                path == PACKAGE / "__init__.py"
                and node.module == "suites"
                and node.level == 1
                and [alias.name for alias in node.names] == ["UnsupportedAlgorithm"]
            ):
                continue
            if node.level and not node.module:
                yield from (alias.name for alias in node.names)
            else:
                yield (node.module or "").split(".")[0]


class Structure(unittest.TestCase):
    def setUp(self) -> None:
        self.files = sorted(PACKAGE.rglob("*.py"))

    def test_borders(self) -> None:
        self.assertEqual({module_of(path) for path in self.files}, set(MAY_IMPORT))
        for path in self.files:
            module = module_of(path)
            ours = {name for name in imports(path) if name in MAY_IMPORT or "hybrid" in name}
            with self.subTest(path=path.name):
                self.assertLessEqual(ours, MAY_IMPORT[module])

    def test_only_suites_calls_cryptography(self) -> None:
        users = {module_of(path) for path in self.files if CRYPTOGRAPHY & set(imports(path))}
        self.assertEqual(users, {"suites"})

    def test_nothing_reaches_outside(self) -> None:
        for path in self.files:
            self.assertFalse(OUTSIDE & set(imports(path)), path.name)

    def test_source_files(self) -> None:
        for path in [*self.files, *ROOT.glob("tests/*.py"), *ROOT.glob("examples/*.py")]:
            lines = path.read_text(encoding="utf-8").splitlines()
            with self.subTest(path=path.name):
                self.assertEqual(lines[0], "# SPDX-License-Identifier: Apache-2.0 OR MIT")
                self.assertLessEqual(len(lines), 310)
