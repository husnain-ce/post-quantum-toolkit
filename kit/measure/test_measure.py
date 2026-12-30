# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run with python3 -B -m unittest discover -s kit/measure."""

import base64
import json
import unittest
from pathlib import Path

from model import SUITES, file_size


class FileSize(unittest.TestCase):
    def test_known_files(self):
        vectors = Path(__file__).resolve().parents[1] / "vectors/vectors.json"
        seen = set()
        for case in json.loads(vectors.read_bytes())["open_cases"]:
            if case["result"] != "ok":
                continue
            with self.subTest(case=case["id"]):
                wire = base64.b64decode(case["file"], validate=True)
                suite = SUITES[int.from_bytes(wire[4:6], "big") - 1]
                purpose_bytes = len(case["purpose"].encode("ascii"))
                signed = bool(wire[55 + purpose_bytes])
                at = 56 + purpose_bytes + 32 * signed
                recipients = int.from_bytes(wire[at : at + 2], "big")
                seen.add((suite, signed))
                self.assertEqual(
                    file_size(suite, case["plaintext_length"], recipients, signed, purpose_bytes),
                    len(wire),
                )
        self.assertEqual(seen, {(s, flag) for s in SUITES for flag in (False, True)})

    def test_last_record_including_empty_and_full(self):
        for n, records in ((0, 1), (1, 1), (65535, 1), (65536, 1), (65537, 2), (2**32, 65536)):
            self.assertEqual(file_size(SUITES[0], n, 1, False), 1297 + n + 28 * records)

    def test_largest_header(self):
        self.assertEqual(file_size(SUITES[1], 0, 64, True, 63), 116632)
        for args in [(-1, 1, 7), (2**32 + 1, 1, 7), (1, 0, 7), (1, 65, 7), (1, 1, 0), (1, 1, 64)]:
            n, count, purpose = args
            with self.assertRaises(ValueError):
                file_size(SUITES[0], n, count, True, purpose)


class Sampling(unittest.TestCase):
    def test_reproducible_balanced_blocks(self):
        from collections import Counter

        from model import LANGUAGES, schedule

        rounds = list(schedule(quick=False))
        self.assertEqual(len(rounds), 9)
        self.assertEqual(rounds, list(schedule(quick=False)))
        orders = Counter()
        cases = {(s, r, b) for s in SUITES for r in (1, 64) for b in (False, True)}
        cases.add(("aes", 0, False))
        for blocks in rounds:
            self.assertCountEqual([case for case, _, _ in blocks], cases)
            for case, sizes, languages in blocks:
                self.assertCountEqual(languages, LANGUAGES)
                self.assertCountEqual(sizes, [1024, 2**20, 8 * 2**20, 64 * 2**20])
                orders[case, languages[0]] += 1
        self.assertEqual(set(orders.values()), {3})
        self.assertEqual(len(orders), len(cases) * 3)
        for case in cases:
            first = Counter(sizes[0] for blocks in rounds for c, sizes, _ in blocks if c == case)
            self.assertEqual(sorted(first.values()), [2, 2, 2, 3])
        self.assertEqual(len(list(schedule(quick=True))), 3)

    def test_no_clipping_and_inclusive_quartiles(self):
        from model import summary

        row = summary([3000000, 1000000, 2000000, 4000000, 900000000])
        self.assertEqual(row["median_ms"], 3)
        self.assertEqual(row["q1_ms"], 2)
        self.assertEqual(row["q3_ms"], 4)
        self.assertEqual(row["samples_ns"][-1], 900000000)
        with self.assertRaises(ValueError):
            summary([1, 0, 2])

    def test_fit_and_departure_from_line(self):
        from model import fit, summary

        sizes = [1024, 2**20, 8 * 2**20, 64 * 2**20]
        points = [summary([2000000 + n] * 5) for n in sizes]
        result = fit(sizes, points)
        self.assertAlmostEqual(result["fixed_ms"], 2)
        self.assertAlmostEqual(result["ms_per_mib"], 1.048576)
        self.assertEqual(result["residual_ms"], [0] * 4)
        self.assertTrue(result["fits"])
        points[2] = summary([60000000] * 5)
        curve = fit(sizes, points)
        self.assertFalse(curve["fits"])
        self.assertGreater(curve["residual_ms"][2], 0)
        self.assertIn(sizes[2], curve["miss_bytes"])


class WorkerResults(unittest.TestCase):
    def test_reports_wrong_byte_and_missing_response(self):
        from model import check_sizes

        case = SUITES[0], 1, False
        ok = {"size": 1, "wire": 1326}
        self.assertEqual(check_sizes(case, [1], [ok]), [1326])
        with self.assertRaisesRegex(ValueError, "1326"):
            check_sizes(case, [1], [dict(ok, wire=1327)])
        with self.assertRaises(ValueError):
            check_sizes(case, [1, 2], [ok])
        with self.assertRaises(ValueError):
            check_sizes(case, [2], [ok])
        self.assertEqual(check_sizes(("aes", 0, False), [1], [dict(ok, wire=17)]), [17])


class PublishedResults(unittest.TestCase):
    """Check the evidence independently after a full run."""

    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(Path(__file__).with_name("results.json").read_bytes())

    def check_times(self, timing):
        from model import summary

        self.assertEqual(len(timing["samples_ns"]), 9)
        self.assertEqual(timing, summary(timing["samples_ns"]))

    def test_matrix(self):
        from model import LANGUAGES, SIZES, fit, schedule

        d = self.report
        self.assertFalse(d["quick"])
        self.assertEqual(d["plain_bytes"], list(SIZES))
        expected = {(lang, *case) for case, _, langs in next(schedule(False)) for lang in langs}
        self.assertEqual(len(d["cases"]), len(expected))
        for lang in LANGUAGES:
            self.check_times(d["cli_help"][lang])
        for row in d["cases"]:
            suite, count, signed = row["suite"], row["recipients"], row["signed"]
            expected.remove((row["language"], suite, count, signed))
            self.assertEqual(
                row["wire_bytes"],
                [file_size(suite, n, count, signed) if count else n + 16 for n in SIZES],
            )
            for key, present in [("make_readers", count > 0), ("make_signer", signed)]:
                self.assertEqual(present, key in row)
                if present:
                    self.check_times(row[key])
            for op in ("seal", "open"):
                series = row[op]["times"]
                self.assertEqual(len(series), len(SIZES))
                for timing in series:
                    self.check_times(timing)
                self.assertEqual(row[op]["fit"], fit(SIZES, series))
        self.assertFalse(expected)

    def test_table_shows_misses_and_spread(self):
        import contextlib
        import io

        from show import cell, display

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            display(self.report)
        table = out.getvalue()
        self.assertEqual(table.count("residuals (ms)"), 78)
        self.assertIn("Peak RSS", table)
        self.assertEqual(cell(dict(median_ms=2, q1_ms=1, q3_ms=4)), "2 (3)")
        bad = sum(
            not row[op]["fit"]["fits"] for row in self.report["cases"] for op in ("seal", "open")
        )
        self.assertEqual(table.count("poor fit"), bad)

    def test_display_keeps_slow_calls_and_noisy_medians_visible(self):
        import contextlib
        import io
        from copy import deepcopy

        from model import summary
        from show import display

        # Use a fixed example so a fresh run can change the published numbers.
        d = deepcopy(self.report)
        d["cases"] = d["cases"][:1]
        for op in ("seal", "open"):
            d["cases"][0][op]["fit"]["residual_ms"] = [0] * 4
        series = d["cases"][0]["open"]
        series["times"][1] = summary([500000, 700000, 1000000, 1100000, 84100000])
        series["fit"]["residual_ms"][1] = -0.23
        d["node_repeat_open"]["runs"] = [
            {"size": 8388608, "calls": [{"wall_ns": 8390000}, {"wall_ns": 4920000}]}
        ]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            display(d)
        table = out.getvalue()
        # A wide interquartile range can let a 23% miss pass the fit rule.
        self.assertIn("1048576 bytes -23.0% (within IQR width)", table)
        self.assertIn("max 84.1", table)
        self.assertIn("8388608 bytes, first 8.39 ms, second 4.92 ms", table)

    def test_all_boundaries_and_memory(self):
        from model import LANGUAGES, MIB, SIZES, peaks

        d = self.report
        self.assertEqual(len(d["edges"]), 12)
        self.assertEqual(d["edge_plain_bytes"], [0, 1, 65535, 65536, 65537])
        for case in d["edges"]:
            for lang in LANGUAGES:
                self.assertEqual(
                    case[lang],
                    [
                        file_size(case["suite"], n, case["recipients"], case["signed"])
                        for n in d["edge_plain_bytes"]
                    ],
                )
        memory = d["memory"]
        self.assertEqual(memory["plain_bytes"], [0, *SIZES])
        for lang in LANGUAGES:
            for op in ("seal", "open"):
                rows = memory["peak_rss"][lang][op]
                self.assertEqual(len(rows), 1 + len(SIZES))
                for row in rows:
                    self.assertEqual(len(row["samples_bytes"]), 5)
                    self.assertEqual(row, peaks(row["samples_bytes"]))
                    self.assertTrue(
                        0 < min(row["samples_bytes"]) <= max(row["samples_bytes"]) < 2048 * MIB
                    )
        self.assertEqual(len(d["python_64_p384_profiles"]), 5)

    def test_experiment_keeps_repeats_separate(self):
        from model import MIB

        experiment = self.report["node_repeat_open"]
        observations = experiment["runs"]
        self.assertCountEqual([row["size"] for row in observations], [8 * MIB, 64 * MIB] * 9)
        for row in observations:
            self.assertEqual(row["wire"], file_size("pure-1024", row["size"], 64, False))
            self.assertEqual(len(row["calls"]), 6)
            for call in row["calls"]:
                self.assertGreater(call["wall_ns"], 0)
                self.assertGreaterEqual(call["minor_faults"], 0)
                self.assertGreaterEqual(call["cpu_us"], 0)
