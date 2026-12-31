#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Draw compare.svg from compare.json and print the table for the README.

python3 kit/measure/compare_picture.py
"""

import html
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
OURS, OTHERS, PAPER, INK, SOFT, LINE = "#1864ab", "#8a877e", "#fbfaf7", "#1d1b17", "#5f5b52", "#d9d6cd"
WIDTH, NAMES, BAR, STEP = 900, 150, 16, 24
PANELS = (
    ("Encrypt 1 MiB", "milliseconds", lambda row: row["seal"]["1 MiB"]["median_ms"]),
    ("Encrypt 64 MiB", "milliseconds", lambda row: row["seal"]["64 MiB"]["median_ms"]),
    ("Memory for 64 MiB", "MiB at the peak", lambda row: row["seal"]["64 MiB"]["peak_mib"]),
)


def shown(value):
    return f"{value:.1f}" if value < 9.95 else f"{value:.0f}"


def draw(data):
    # Signed files do more work, and only our program signs. The table has them.
    rows = [(name, row) for name, row in data["programs"].items() if not name.endswith("signed")]
    rows.sort(key=lambda item: item[1]["seal"]["64 MiB"]["median_ms"])
    height = 132 + STEP * len(rows) + 44
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" '
        'role="img" aria-labelledby="t d" font-family="ui-sans-serif, system-ui, sans-serif">',
        '<title id="t">Post-quantum file encryption: time and memory of seven programs</title>'.replace(
            "seven", {6: "six", 7: "seven", 8: "eight"}.get(len(rows), str(len(rows)))
        ),
    ]
    spoken = "; ".join(
        f"{name}: " + ", ".join(f"{title} {shown(value(row))} {unit}" for title, unit, value in PANELS)
        for name, row in rows
    )
    out.append(f'<desc id="d">{html.escape(spoken)}</desc>')
    out.append(f'<rect width="{WIDTH}" height="{height}" fill="{PAPER}"/>')

    def text(x, y, words, size=13, fill=INK, anchor="start", weight=400):
        out.append(
            f'<text x="{x:g}" y="{y:g}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" '
            f'font-weight="{weight}">{html.escape(words)}</text>'
        )

    text(24, 36, "What post-quantum file encryption costs, one process per file", 18, weight=600)
    out.append(f'<rect x="24" y="52" width="11" height="11" rx="2" fill="{OURS}"/>')
    text(40, 62, "this project")
    out.append(f'<rect x="130" y="52" width="11" height="11" rx="2" fill="{OTHERS}"/>')
    text(146, 62, "others")
    text(WIDTH - 24, 62, "Shorter is better. Each panel has its own scale.", 13, SOFT, "end")
    room = (WIDTH - 24 - NAMES - 24) / len(PANELS)
    for i, (title, unit, value) in enumerate(PANELS):
        left = 24 + NAMES + i * room
        full = room - 62
        most = max(value(row) for _, row in rows)
        text(left, 96, title, 13, weight=600)
        text(left, 112, unit, 12, SOFT)
        out.append(f'<line x1="{left:g}" x2="{left:g}" y1="122" y2="{126 + STEP * len(rows)}" stroke="{LINE}"/>')
        for j, (name, row) in enumerate(rows):
            y = 126 + j * STEP
            long = max(2.0, full * value(row) / most)
            curve = min(4.0, long / 2)
            color = OURS if name.startswith("hfc") else OTHERS
            out.append(
                f'<path d="M{left:g} {y}h{long - curve:.1f}q{curve:g} 0 {curve:g} {curve:g}v{BAR - 2 * curve:g}'
                f'q0 {curve:g} {-curve:g} {curve:g}H{left:g}z" fill="{color}"/>'
            )
            text(left + long + 6, y + 12.5, shown(value(row)), 12)
            if i == 0:
                text(24, y + 12.5, name, 13)
    text(24, height - 16, f"Middle of {data['rounds']} runs. {data['machine']}.", 12, SOFT)
    return "\n".join([*out, "</svg>"]) + "\n"


def table(data):
    sizes = list(next(iter(data["programs"].values()))["seal"])
    lines = ["| | " + " | ".join(sizes) + " |", "| --- |" + " ---: |" * len(sizes)]
    for name, row in data["programs"].items():
        cells = []
        for size in sizes:
            seal, back = row["seal"][size], row["open"][size]
            memory = max(seal["peak_mib"], back["peak_mib"])
            cells.append(f"{shown(seal['median_ms'])} / {shown(back['median_ms'])} ms, {memory:,.0f} MiB")
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    result = json.loads((HERE / "compare.json").read_text())
    (HERE / "compare.svg").write_text(draw(result))
    print(table(result), end="")
