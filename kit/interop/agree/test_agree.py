# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Test the judge independently, including a unanimous wrong answer."""

import io
import json
import os
import random
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from time import monotonic

from agree import generate, replay
from cases import STEP0, STEP6, Case, from_vector, regressions, success
from compare import Comparison, mismatch, serialize
from drivers import HERE, KIT, WRITERS
from files import file_cases
from reduce_case import reduce_case, wrong_key_syntax
from texts import key_cases, policy_cases, valid_policy


def fixtures():
    return json.loads(Path(os.environ.get("HFC_VECTORS", KIT / "vectors/vectors.json")).read_text())


def fake_seal(writer, plain, policy, name, now, recipients, sign):
    # Make lengths deterministic for generator tests only. No reader sees these bytes.
    scheme = int(recipients[0][1]) - 1
    fixed = 58 + len(name) + (32 + (3373, 4723, 4627)[scheme] if sign else 0)
    fixed += (1200, 1745, 1648)[scheme] * len(recipients) + (32, 48, 48)[scheme]
    fixed += 28 * max(1, (len(plain) + 65535) // 65536)
    return bytes(fixed) + plain


class Generator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = fixtures()

    def test_policy_oracle_and_boundaries(self):
        for seed in range(10):
            cases = list(policy_cases(random.Random(seed)))
            for case in cases:
                self.assertEqual(valid_policy(case.request["text"]), case.want == "ok", case.name)
            sizes = [len(c.request["text"].encode()) for c in cases if "-bytes-" in c.name]
            self.assertEqual(sizes, [65535, 65536, 65537])

    def test_key_grammar(self):
        cases = list(key_cases(random.Random(8), self.vectors))
        self.assertEqual(len({c.want for c in cases if c.want.startswith("ok")}), 12)
        for c in cases:
            if c.name.endswith(("-base", "-short", "-long")):
                self.assertFalse(wrong_key_syntax(c.request["text"]), c.name)
            if c.name.endswith(("-check", "-bits", "-kind", "-suite", "-alphabet")):
                self.assertTrue(wrong_key_syntax(c.request["text"]), c.name)

    def test_seed_round_trip_and_coverage(self):
        left = generate(0, self.vectors, fake_seal, False)
        right = generate(0, self.vectors, fake_seal, False)
        ids, results, writers, sizes = set(), set(), set(), set()
        for c, other in zip(left, right, strict=True):
            self.assertEqual(c, other)
            self.assertNotIn(c.name, ids)
            ids.add(c.name)
            results.add(c.want.split()[0])
            if c.request["op"] == "open" and c.name.endswith("-base"):
                writers.add(c.name.removeprefix("seed-0-0-"))
                sizes.add(int(c.want.split()[1]))
            self.assertEqual(c, from_vector(c.section, json.loads(serialize(c))))
        self.assertEqual(len(writers), len(WRITERS) * 3 * 2)
        self.assertTrue({0, 1, 65535, 65536, 65537} <= sizes)
        self.assertEqual(
            results,
            {
                "ok",
                "bad-key",
                "bad-policy",
                "bad-file",
                "not-allowed",
                "no-key",
                "too-large",
                "bad-argument",
                "failed",
            },
        )
        self.assertNotEqual(
            next(policy_cases(random.Random(1))), next(policy_cases(random.Random(2)))
        )

    def test_regressions_have_spec_rulings(self):
        item = dict(id="s1-enc-x25519-high-bit", result="ok")
        with self.assertRaisesRegex(ValueError, "contradicts"):
            list(regressions({"open_cases": [item]}))
        for case in regressions(self.vectors):
            if case.section == STEP0:
                self.assertEqual(case.want, "bad-argument")
            if case.section == STEP6:
                self.assertEqual(case.want, "failed")

    def test_policy_changes_keep_the_same_file(self):
        seen = {}
        for c in file_cases(random.Random(21), fake_seal):
            if "-migration-" not in c.name:
                continue
            group, change = c.name.split("-migration-")
            seen.setdefault(group, {})[change] = c
            self.assertTrue(valid_policy(c.request["policy"]))
            self.assertEqual(c, from_vector(c.section, json.loads(serialize(c))))
        self.assertEqual(len(seen), len(WRITERS) * 3 * 2)
        for group, cases in seen.items():
            base = cases["current"]
            for which in ("floor", "inside", "retired", "raised", "other-purpose"):
                case = cases[which]
                self.assertEqual(case.request["file"], base.request["file"])
                self.assertEqual(
                    case.want, base.want if which in ("floor", "inside") else "not-allowed"
                )
            if "-signed" in group:
                signer = base.request["signers"][0]
                for i, position in enumerate(("first", "middle", "last")):
                    self.assertEqual(cases[position].want, base.want)
                    listed = cases[position].request["signers"]
                    self.assertEqual(len(set(listed)), 3)
                    self.assertEqual(listed[i], signer)
                self.assertNotIn(signer, cases["missing"].request["signers"])
                self.assertEqual(cases["missing"].want, "not-allowed")
            # A reader requiring equality with today's write suite
            # would reject a file the read list still permits.
            wrong = dict.fromkeys((*WRITERS, "c"), "not-allowed")
            self.assertEqual(mismatch(cases["inside"], wrong), wrong)

    def test_replay_keeps_exact_bytes(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            path = Path(tmp) / "saved"
            cases = [
                next(policy_cases(random.Random(5))),
                next(key_cases(random.Random(5), self.vectors)),
            ]
            source = generate(1, self.vectors, fake_seal, False)
            cases.append(next(c for c in source if c.section == "§7 step 7"))
            path.write_text("".join(serialize(c, "same") + "\n" for c in cases))
            self.assertEqual(list(replay(path, "same")), cases)
            with self.assertRaisesRegex(ValueError, "original public test keys"):
                list(replay(path, "different"))


class Judge(unittest.TestCase):
    def test_matching_readers_produce_no_witness(self):
        case = next(policy_cases(random.Random(0)))
        answers = dict.fromkeys((*WRITERS, "c"), case.want)
        output = io.StringIO()
        judge = Comparison(lambda _: answers, io.StringIO(), output)
        judge.check(case)
        self.assertEqual(judge.finish(monotonic() + 1), 0)
        self.assertEqual(output.getvalue(), "")

    def test_five_wrong_answers_still_fail(self):
        case = next(policy_cases(random.Random(99)))
        wrong = dict.fromkeys((*WRITERS, "c"), "bad-policy")
        log, output = io.StringIO(), io.StringIO()
        judge = Comparison(lambda _: wrong, log, output)
        judge.check(case)
        self.assertEqual(judge.finish(monotonic() + 2), 1)
        self.assertEqual(log.getvalue().count("gave bad-policy"), 5)
        reduced = json.loads(output.getvalue())["policy_cases"][0]
        self.assertTrue(valid_policy(reduced["text"]))
        self.assertLess(len(reduced["text"]), len(case.request["text"]))

    def test_digest_and_length_are_part_of_the_answer(self):
        case = Case("plain", "§7 step 7", success(b"abc"), {"op": "open"})
        answers = dict.fromkeys((*WRITERS, "c"), case.want)
        answers["c"] = success(b"xyz")
        answers["python"] = case.want.replace("ok 3", "ok 2")
        self.assertEqual(set(mismatch(case, answers)), {"c", "python"})
        del answers["go"]
        with self.assertRaises(RuntimeError):
            mismatch(case, answers)

    def test_reduction_preserves_the_ruling(self):
        c = Case("key", "§3.4", "bad-key", dict(op="key", text="prefix#suffix\r", public=""))
        reduced = reduce_case(c, lambda x: "\r" in x.request["text"], monotonic() + 2)
        self.assertEqual(reduced.request["text"], "\r")
        c = replace(c, request=dict(op="key", text="hfc0.key", public=""))
        self.assertEqual(reduce_case(c, lambda _: True, 0), c)

    def test_no_silent_empty_pass(self):
        with self.assertRaises(ValueError):
            Comparison(None).finish(monotonic())
