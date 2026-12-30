# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Policy documents and policies made in code."""

from hybrid_file_crypto import ErrorKind, Policy, Purpose

from .support import SUITES, KitTestCase

ID = "0123456789abcdef" * 4
HEAD = f"hfc0 policy\nid {ID}\nversion 3\n"
LINE = "purpose archive write=hybrid-x25519 read=hybrid-x25519,hybrid-p384 signed=yes min-version=1"


class Documents(KitTestCase):
    def refuse(self, text: str | bytes) -> None:
        with self.subTest(text=repr(text)[:90]):
            self.assert_kind(ErrorKind.BAD_POLICY, lambda: Policy.parse(text))

    def test_example_of_the_specification(self) -> None:
        policy = Policy.parse(HEAD + LINE)
        rules = Purpose("archive", "hybrid-x25519", SUITES[:2], True, 1)
        self.assertEqual(policy, Policy(bytes.fromhex(ID), 3, (rules,)))
        self.assertEqual(policy.to_text(), HEAD + LINE + "\n")

    def test_comments_and_empty_lines(self) -> None:
        text = "# top\n\n" + HEAD.replace("\n", "\n#\n\n") + LINE + "\n\n# é end"
        self.assertEqual(Policy.parse(text), Policy.parse(text.encode()))

    def test_wrong_documents(self) -> None:
        good = HEAD + LINE
        for old, new in (
            ("\n", "\r\n"),
            ("hfc0 policy", "hfc1 policy"),
            (ID, ID.upper()),
            (ID, ID[:-1]),
            ("version 3", "version 0"),
            ("version 3", "version 03"),
            ("version 3", "version +3"),
            ("version 3", "version ٣"),
            ("version 3", "version 3 "),
            ("version 3", "version 9007199254740992"),
            ("version 3", "version " + "9" * 5000),
            ("min-version=1", "min-version=0"),
            ("min-version=1", "min-version=4"),
            ("signed=yes", "signed=true"),
            ("purpose archive", "purpose  archive"),
            ("purpose archive", "purpose Archive"),
            ("purpose archive", "purpose .archive"),
            ("purpose archive", "purpose " + "a" * 64),
            ("purpose archive", "\ufeffpurpose archive"),
            (" min-version=1", ""),
            (" signed=yes min-version=1", " min-version=1 signed=yes"),
            ("write=hybrid-x25519", "write=pure-1024"),
            ("write=hybrid-x25519", "write=hybrid-x25519,hybrid-p384"),
            ("hybrid-x25519,hybrid-p384", "hybrid-p384,hybrid-x25519"),
            ("hybrid-x25519,hybrid-p384", "hybrid-x25519,hybrid-x25519"),
            ("hybrid-x25519,hybrid-p384", "hybrid-x25519,"),
            ("hybrid-x25519,hybrid-p384", "hybrid-x25519,pure-768"),
        ):
            self.assertIn(old, good)
            self.refuse(good.replace(old, new))
        for text in ("", HEAD, HEAD + LINE + "\n" + LINE, LINE + "\n" + HEAD, good + "\nmore"):
            self.refuse(text)
        self.refuse(good + "\n# a\rb")
        self.refuse(good.encode() + b"\n#\xff")
        self.refuse(good + "\n#\ud800")

    def test_size_and_count(self) -> None:
        good = HEAD + LINE + "\n#"
        # Two bytes for each letter: the limit counts bytes and not characters.
        room = 65536 - len(good)
        Policy.parse(good + "é" * (room // 2) + "x" * (room % 2))
        self.refuse(good + "é" * (room // 2) + "x" * (room % 2 + 1))
        lines = [LINE.replace("archive", f"p{index}") for index in range(257)]
        self.assertEqual(len(Policy.parse(HEAD + "\n".join(lines[:256])).purposes), 256)
        self.refuse(HEAD + "\n".join(lines))


class Objects(KitTestCase):
    def test_fresh_ids(self) -> None:
        rules = Purpose("archive", SUITES[0], SUITES[:1], False)
        first, second = Policy.new(rules), Policy.new(rules)
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(first.version, 1)

    def test_wrong_purposes(self) -> None:
        good = {"name": "a", "write": SUITES[0], "read": SUITES[:1], "signed": False}
        for change in (
            {"name": "a\n"},
            {"name": None},
            {"read": ()},
            {"read": SUITES[0]},
            {"read": [SUITES[0]]},
            {"write": None},
            {"signed": "no"},
            {"min_version": True},
            {"min_version": 0},
        ):
            with self.subTest(change=change):
                self.assert_kind(ErrorKind.BAD_POLICY, lambda c=change: Purpose(**(good | c)))

    def test_wrong_policies(self) -> None:
        rules = Purpose("a", SUITES[0], SUITES[:1], False)
        for arguments in (
            (bytes(31), 1, (rules,)),
            (bytes(32), 2**53, (rules,)),
            (bytes(32), 1, ()),
            (bytes(32), 1, [rules]),
            (bytes(32), 1, (rules, rules)),
            (bytes(32), 1, ("a",)),
        ):
            with self.subTest(arguments=arguments):
                self.assert_kind(ErrorKind.BAD_POLICY, lambda a=arguments: Policy(*a))
