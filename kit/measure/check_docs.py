# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check published counts and tables without measuring again or loading a library."""

import base64
import json
import unittest
from pathlib import Path
from statistics import median

import compare_picture
from model import LANGUAGES, MIB, SUITES, WIDTHS, file_size

KIT = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads((KIT / path).read_bytes())


class Counts(unittest.TestCase):
    def test_widths(self):
        data = load("vectors/vectors.json")
        widths = set()
        for case in data["key_cases"]:
            if not case["valid"]:
                continue
            line = next(s for s in case["text"].splitlines() if s.startswith("hfc0."))
            raw = base64.urlsafe_b64decode(line.split(".")[-1] + "==")
            widths.add((case["suite"], case["kind"], len(raw) - 4))
        roles = ("secret-decryption", "public-encryption", "secret-signing", "public-verification")
        sizes = ((32, 1216, 64, 1984), (32, 1665, 80, 2689), (64, 1568, 32, 2592))
        self.assertEqual(
            widths,
            {
                (suite, role, width)
                for suite, row in zip(SUITES, sizes, strict=True)
                for role, width in zip(roles, row, strict=True)
            },
        )
        for case in data["derive_cases"]:
            if case["kind"] == "unwrap":
                lengths = [len(bytes.fromhex(case[k])) for k in ("enc", "wrapped", "file_key")]
                self.assertEqual(lengths, [WIDTHS[case["suite"]][0], 48, 32])

    def test_fixtures(self):
        data = load("vectors/vectors.json")
        counts = [len(data[k + "_cases"]) for k in ("key", "policy", "derive", "open")]
        self.assertEqual(counts, [117, 100, 9, 305])
        self.assertEqual(sum(counts), 531)
        cases = {c["id"]: c for c in data["open_cases"]}
        self.assertEqual(sum(c["result"] == "bad-key" for c in cases.values()), 1)
        self.assertEqual(sum(k.startswith("s1-enc-x25519-") for k in cases), 2)
        case = cases["s2-signed-65537"]
        self.assertIn(
            f"ok {case['plaintext_length']} {case['plaintext_sha256']}",
            (KIT / "interop/reader-c/README.md").read_text(),
        )
        order = cases["s1-order-signers-before-limit"]
        self.assertEqual(len(base64.b64decode(order["file"])), 1335)
        zero = load("interop/model/zero.json")["open_cases"][0]
        self.assertEqual(len(base64.b64decode(zero["file"])), 1320)
        errors = load("vectors/seal-errors.json")
        self.assertEqual(len(errors), 126)
        self.assertEqual(sum(not second for _, second, _ in errors), 16)
        self.assertEqual(sum(bool(second) for _, second, _ in errors), 110)
        self.assertEqual(len(load("vectors/command-cases.json")), 29)
        self.assertEqual(len(list(KIT.glob("examples/*/README.md"))), 3)

    def test_bounds(self):
        prefix = 3 + 1 + 2 + 32 + 8 + 8 + 1 + 63 + 1 + 32 + 2
        entries = max(64 * (32 + enc + 48) for enc, _, _ in WIDTHS.values())
        trailer = max(tag + signature for _, tag, signature in WIDTHS.values())
        self.assertEqual((prefix, entries, trailer), (153, 111680, 4771))
        self.assertLess(prefix + entries + trailer, 131072)
        self.assertEqual(131072 + 28, 131100)
        self.assertEqual(131072 + 65536 * (65536 + 28), 4296933376)
        rows = 12 + 3 * 2 * 8 * 7 * 13 * 2 * 2 * 3
        self.assertEqual((rows, rows * len(SUITES) * 5), (52428, 786420))

    def test_comparison(self):
        data = load("measure/compare.json")
        self.assertIn("hfc, Rust", data["programs"])
        self.assertIn(compare_picture.table(data), (KIT / "measure/README.md").read_text())
        self.assertEqual(compare_picture.draw(data), (KIT / "measure/compare.svg").read_text())

    def test_film(self):
        run = load("docs/film/run.json")
        end = 0
        lengths = {}
        for name, start, length in run["parts"]:
            self.assertEqual(start, end)
            end += length
            lengths[name] = length
        self.assertEqual(end, len(base64.b64decode(run["file"], validate=True)))
        self.assertEqual(end, file_size(SUITES[0], len(run["note"].encode()), 1, True))
        self.assertEqual(
            (end, lengths["lattice"], lengths["curve"], lengths["content"]), (4744, 1088, 32, 14)
        )
        self.assertEqual(lengths["sign-lattice"] + lengths["sign-curve"], 3373)
        self.assertEqual(len(run["opened"]), len(LANGUAGES) ** 2)
        self.assertTrue(all(run["opened"].values()))

    def test_simulation(self):
        run = load("docs/film/run.json")
        parts = {name: (start, length) for name, start, length in run["parts"]}
        size = {name: length for name, (_, length) in parts.items()}
        header = parts["check"][0]
        record = size["nonce"] + size["content"] + size["content-tag"]
        signature = size["sign-lattice"] + size["sign-curve"]
        end = header + size["check"] + record + signature
        self.assertEqual(end, len(base64.b64decode(run["file"], validate=True)))
        board = load("docs/boards/simulation.excalidraw")
        words = {e["text"] for e in board["elements"] if e["type"] == "text"}
        drawn = {f"{n:,} B" for n in (header, size["check"], record, signature)} | {f"{end:,} bytes"}
        self.assertEqual(drawn - words, set())
        page = (KIT / "docs/boards/simulation.html").read_text()
        for name, label in (("lattice", "{:,} B"), ("curve", "{} B"), ("wrapped", "wrapped F, {} B")):
            self.assertIn(f'"label":"{label.format(size[name])}"', page)
        script = (KIT / "docs/boards/simulation.js").read_text()
        self.assertIn(script, page)
        self.assertIn(f"one of the {end:,} bytes, the one at offset {run['changed']['at']:,}", script)
        self.assertIn(f"returns: {run['note'].strip()}", script)

    def test_size_table(self):
        readme = (KIT / "measure/README.md").read_text()
        columns = [
            (58 + tag, enc + 80, signature + 32, 28) for enc, tag, signature in WIDTHS.values()
        ]
        for row in zip(*columns, strict=True):
            self.assertIn(" | ".join(f"{n:,}" for n in row) + " |", readme)
        self.assertEqual(file_size(SUITES[0], MIB, 1, False) - MIB, 1745)
        self.assertIn("1,745 bytes", readme)

    def test_measurement_tables(self):
        report = load("measure/results.json")
        readme = (KIT / "measure/README.md").read_text()
        names = ("Go", "Python", "TypeScript")
        cases = {
            (c["language"], c["suite"], c["recipients"], c["signed"]): c for c in report["cases"]
        }

        def check_row(name, cells):
            self.assertIn("| " + " | ".join([name, *cells]) + " |", readme)

        def times(lang, suite, readers, signed, index):
            pair = []
            for op in ("seal", "open"):
                point = cases[lang, suite, readers, signed][op]["times"][index]
                ms = median(point["samples_ns"]) / 1e6
                pair.append(f"{ms:.1f}" if ms < 10 else f"{ms:.0f}")
            return " / ".join(pair)

        for lang, name in zip(LANGUAGES, names, strict=True):
            unsigned = [times(lang, SUITES[0], 1, False, i) for i in range(4)]
            signed = times(lang, SUITES[0], 1, True, -1)
            check_row(name, [*unsigned, signed, times(lang, "aes", 0, False, -1)])
            peaks = report["memory"]["peak_rss"][lang]
            pairs = []
            growth = []
            for op in ("seal", "open"):
                mib = [median(p["samples_bytes"]) / MIB for p in peaks[op]]
                pairs.append([f"{mib[i]:.0f}" for i in (0, 2, 3, 4)])
                growth.append(f"{(mib[-1] - mib[0]) / 64:.1f}")
            cells = [" / ".join(pair) for pair in zip(*pairs, strict=True)]
            cells.append(growth[0] if growth[0] == growth[1] else " / ".join(growth))
            check_row(name, cells)
        for suite in SUITES:
            check_row(f"`{suite}`", [times(lang, suite, 64, False, 0) for lang in LANGUAGES])

    def test_reported_samples(self):
        report = load("measure/results.json")
        self.assertEqual(report["machine"]["ram_bytes"], 24 * 1024**3)
        points = [case[op] for case in report["cases"] for op in ("seal", "open")]
        self.assertEqual(len(points), 78)
        self.assertEqual(sum(len(p["times"]) for p in points), 312)
        self.assertEqual(sum(not p["fit"]["fits"] for p in points), 2)
        signed = next(
            c
            for c in report["cases"]
            if c["language"] == "python"
            and c["signed"]
            and c["recipients"] == 1
            and c["suite"] == SUITES[0]
        )
        samples = signed["open"]["times"][0]["samples_ns"]
        self.assertEqual(round(median(samples) / 1e6, 2), 1.59)
        self.assertEqual(round(max(samples) / 1e6, 1), 84.1)
        runs = report["node_repeat_open"]["runs"]
        pairs = [r["calls"][:2] for r in runs if r["size"] == 8 * MIB]
        self.assertEqual(len(pairs), 9)
        self.assertTrue(all(a["wall_ns"] > b["wall_ns"] for a, b in pairs))
        self.assertEqual(
            [round(median(p[i]["wall_ns"] for p in pairs) / 1e6, 2) for i in range(2)],
            [8.39, 4.92],
        )


if __name__ == "__main__":
    unittest.main()
