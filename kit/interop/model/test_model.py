# SPDX-License-Identifier: Apache-2.0 OR MIT
# Mutate one obligation, input or reply at a time. The full sweep runs once
# in bridge.py. These tests keep only a single suite's fixtures in memory.
import base64
import io
import json
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

from bridge import READERS, Comparison, check_zero, expected, zero_limit
from corpus import KIT, Corpus
from coverage_check import cover
from facts import Facts, rows
from model import decide
from prove import prove, worse
from readers import python_answers


GOOD = Facts(
    wants=True,
    named=True,
    wire_ok=True,
    structure=True,
    plain_ok=True,
    same_name=True,
    same_id=True,
    allowed=True,
    version=0,
    clock=0,
    signed=True,
    trusted=True,
    signature=True,
    header="A",
    key_suite=True,
    entry=True,
    unwrap=True,
    tag=True,
    records="A",
)


class Model(unittest.TestCase):
    def test_prefixes(self):
        f = GOOD._replace(
            wants=False,
            plain_ok=False,
            signature=False,
            entry=False,
            wire_ok=False,
            same_name=False,
        )
        self.assertEqual(decide(f), "bad-argument")
        self.assertEqual(decide(f._replace(wants=None)), "too-large")
        self.assertEqual(decide(Facts(None, True, True, False)), "bad-file")
        self.assertEqual(decide(f._replace(wire_ok=True, wants=True)), "too-large")
        self.assertEqual(
            decide(GOOD._replace(trusted=False, signature=False)), "not-allowed"
        )
        self.assertEqual(decide(GOOD._replace(signature=False, entry=False)), "failed")
        self.assertEqual(decide(GOOD._replace(key_suite=False)), "no-key")

    def test_origin_and_unsigned(self):
        self.assertEqual(decide(GOOD), ("A", "A"))
        self.assertEqual(decide(GOOD._replace(records="B")), "failed")
        unsigned = GOOD._replace(
            signed=False, signature=None, trusted=None, named=False
        )
        self.assertEqual(decide(unsigned), "not-allowed")
        self.assertEqual(decide(unsigned._replace(wants=False)), ("A", "A"))

    def test_all_loss_paths_from_success(self):
        edges = list(worse(GOOD))
        self.assertGreaterEqual(len(edges), 17)
        self.assertIn(GOOD._replace(records="damaged"), edges)
        self.assertIn(GOOD._replace(trusted=False, named=False), edges)
        for f in edges:
            self.assertIsInstance(decide(f), str, f)

    def test_wrong_error_and_origin_are_detected(self):
        for f, answer in [
            (GOOD, ("A", "B")),
            (GOOD._replace(signature=False), "no-key"),
        ]:
            with patch("prove.rows", return_value=[f]), patch(
                "prove.decide", return_value=answer
            ):
                with self.assertRaisesRegex(AssertionError, "first error or result"):
                    prove()


class Bridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.texts = json.loads((KIT / "vectors/vectors.json").read_text())["keys"]
        cls.c = Corpus(0, cls.texts)

    def compare(self, facts, wrong):
        results = {f: decide(f) for f in facts}
        calls = [self.c.call(f) for f in facts]
        replies = {}
        for name in READERS:
            lines = []
            for i, (f, answer) in enumerate(results.items()):
                wanted = expected(self.c, f, answer, name)
                if wanted == "failed" and name != "c":
                    wanted += " " + "a" * 64
                lines.append(wrong.get((name, i), wanted))
            replies[name] = lines
        judge = Comparison()
        judge.check(self.c, calls, results, replies.items())
        return judge

    def test_wrong_header_and_digest(self):
        plain = self.c.expected["A", True].split()[:3]
        other = self.c.expected["B", True].split()[3:]
        wrong = {("go", 0): " ".join(plain + other), ("c", 0): "ok 4 wrong"}
        self.assertEqual(self.compare([GOOD], wrong).errors, 2)

    def test_unanimous_mistake_keeps_smallest_example(self):
        facts = [Facts(True, named, True, False) for named in (True, False)]
        judge = self.compare(facts, {(r, i): "no-key" for r in READERS for i in (0, 1)})
        self.assertEqual(judge.errors, 2 * len(READERS))
        log = io.StringIO()
        with redirect_stderr(log), self.assertRaisesRegex(
            AssertionError, "disagreements"
        ):
            judge.finish()
        samples = [json.loads(line) for line in log.getvalue().splitlines()]
        self.assertEqual({s["reader"] for s in samples}, READERS)
        for s in samples:
            self.assertEqual(s["signers"], [])
            self.assertEqual(base64.b64decode(s["file"]), self.c.data[0])

    def test_error_detail_cannot_vary_by_cause(self):
        facts = [GOOD._replace(signature=False), GOOD._replace(records="damaged")]
        self.compare(facts, {}).finish()
        distinct = {("typescript", 1): "failed " + "b" * 64}
        self.assertEqual(self.compare(facts, distinct).errors, 1)

    def test_missing_or_extra_answers_are_fatal(self):
        r = {GOOD: decide(GOOD)}
        call = self.c.call(GOOD)
        for lines in ([], ["bad-file", "bad-file"]):
            with self.assertRaises(ValueError):
                Comparison().check(self.c, [call], r, [("go", lines)])
        with self.assertRaisesRegex(AssertionError, "set of readers"):
            Comparison().check(self.c, [call], r, [])

    def test_other_entry_is_ignored(self):
        for origin in ("A", "B"):
            good = GOOD._replace(header=origin, records=origin)
            broken = good._replace(unwrap=False, tag=None, records=None)
            calls = [self.c.call(good), self.c.call(broken)]
            self.assertEqual(calls[0].file, calls[1].file)
            self.assertNotEqual(calls[0].key, calls[1].key)
            opened, error = python_answers(self.c, calls)
            self.assertEqual(opened, self.c.expected[origin, True])
            self.assertTrue(error.startswith("failed "))

    def test_mislabeled_fixture_is_caught(self):
        c = Corpus(0, self.texts)
        # One representative per file suffices to exercise the reverse map.
        by_file = {}
        for f in rows():
            by_file.setdefault(c.call(f).file, f)
            if len(by_file) == len(c.files):
                break
        selected = dict.fromkeys(by_file.values())
        cover(c, selected)
        i = c.indices["A", True, "last"]
        c.data[i] = c.files["A", True, "tag"]
        with self.assertRaisesRegex(AssertionError, "cover"):
            cover(c, selected)

    def test_zero_limit_control(self):
        c = Corpus(0, self.texts)
        control, refusal = python_answers(c, zero_limit(c))
        self.assertTrue(control.startswith("ok 1 "))
        self.assertEqual(refusal, "too-large")

        # A reader adopting a different API's convention must fail even
        # if the control and all other readers still behave as expected.
        for swapped in READERS:
            replies = []
            for name in READERS:
                full = " ".join(control.split()[:3]) if name == "c" else control
                accepts = (name == "go") != (name == swapped)
                replies.append((name, [full, full if accepts else refusal]))
            with self.subTest(reader=swapped), self.assertRaisesRegex(
                AssertionError, "zero limit"
            ):
                check_zero(c, replies)
