# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The ID of a key, and what open says about the sender."""

import os

from .support import SUITES, CommandTestCase


class KeyID(CommandTestCase):
    def test_id(self) -> None:
        for suite in SUITES:
            with self.subTest(suite=suite):
                self.setUp()
                self.succeed("keygen", "encryption", "--suite", suite, "--out", self.path("key"))
                made = self.printed
                shown = {}
                self.prepare(suite)
                for name in ("bob", "bob.pub", "ann", "ann.pub", "key"):
                    self.succeed("id", self.path(name))
                    self.assertRegex(self.printed, r"\A[0-9a-f]{64}\n\Z")
                    shown[name] = self.printed
                    text = (self.folder / name).read_text(encoding="ascii")
                    (self.folder / "noted").write_text("# mine\n\n" + text, encoding="ascii")
                    (self.folder / "noted").chmod(0o600)
                    self.succeed("id", self.path("noted"))
                    self.assertEqual(self.printed, shown[name])
                self.assertEqual(made, "ID " + shown["key"])
                self.assertEqual(shown["bob"], shown["bob.pub"])
                self.assertEqual(shown["ann"], shown["ann.pub"])
                self.assertEqual(len(set(shown.values())), 3)
                self.succeed(*self.seal("sealed", "--sign", self.path("ann")))
                self.succeed(*self.open("opened", "--trust", self.path("ann.pub")))
                self.assertEqual(self.printed, "Signed by " + shown["ann"])
                self.succeed("inspect", self.path("sealed"))
                self.assertIn("recipient id    " + shown["bob"], self.printed)

    def test_id_refusals(self) -> None:
        self.prepare(SUITES[0], signed=False)
        for name in ("bob", "bob.pub", "ann", "ann.pub"):
            text = (self.folder / name).read_text(encoding="ascii")[:70]
            (self.folder / "cut").write_text(text, encoding="ascii")
            (self.folder / "cut").chmod(0o600)
            self.assertEqual(self.run_command("id", self.path("cut")), 1)
            self.assertIn("bad-key", self.printed)
            self.assertNotIn(text[40:], self.printed)
        self.assertEqual(self.run_command("id", self.path("policy")), 1)
        if os.name == "posix":
            (self.folder / "bob").chmod(0o644)
            self.succeed("id", self.path("bob"))
            self.assertIn("Other users can read or change", self.printed)

    def test_unsigned_is_said(self) -> None:
        self.prepare(SUITES[0], signed=False)
        self.succeed(*self.seal())
        self.succeed(*self.open())
        self.assertRegex(self.printed, "^Not signed")
