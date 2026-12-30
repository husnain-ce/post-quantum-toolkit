# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Read the saved results without installing the kit or running any workers."""

import json
from pathlib import Path
from statistics import median


def cell(point, unit="ms"):
    value = point["median_" + unit]
    spread = point["q3_" + unit] - point["q1_" + unit]
    slow = f" max {max(point['samples_ns']) / 1e6:.3g}" if "samples_ns" in point else ""
    return f"{value:.3g} ({spread:.2g}){slow}"


def display(report):
    print("Median (IQR width) and maximum in ms. Inputs in bytes", *report["plain_bytes"])
    print("CLI --help", *[f"{lang} {cell(p)}" for lang, p in report["cli_help"].items()])
    large = noisy = 0
    for case in report["cases"]:
        print()
        if case["suite"] == "aes":
            print(case["language"], "AES-256-GCM")
        else:
            print(
                case["language"],
                case["suite"],
                case["recipients"],
                "reader key" if case["recipients"] == 1 else "reader keys",
                cell(case["make_readers"]),
                "signer key",
                cell(case["make_signer"]) if case["signed"] else "absent",
            )
        print("  Output bytes", *case["wire_bytes"])
        for op in ("seal", "open"):
            line = case[op]["fit"]
            sign = "fit" if line["fits"] else "poor fit"
            print(f"  {op}", *[cell(t) for t in case[op]["times"]], sep="  ")
            print(
                f"    {sign}  {line['fixed_ms']:.4g} ms fixed  {line['ms_per_mib']:.4g} ms/MiB",
                " residuals (ms)",
                *(f"{r:+.3g}" for r in line["residual_ms"]),
            )
            # A noisy point can pass the fit rule despite a large error.
            for size, err, point in zip(
                report["plain_bytes"], line["residual_ms"], case[op]["times"], strict=True
            ):
                fraction = err / point["median_ms"]
                if abs(fraction) > 0.15:
                    large += 1
                    within = abs(err) <= point["q3_ms"] - point["q1_ms"]
                    noisy += within
                    note = "within IQR width" if within else "outside IQR width"
                    print(f"    {size} bytes {fraction:+.1%} ({note})")
    print(f"\n{large} medians differ by over 15%, {noisy} within the IQR width.")
    if repeat := report.get("node_repeat_open"):
        print("Separate TypeScript open pairs", repeat["suite"], repeat["recipients"], "readers")
        for size in sorted({r["size"] for r in repeat["runs"]}):
            pairs = [r["calls"] for r in repeat["runs"] if r["size"] == size]
            first, second = [median(pair[i]["wall_ns"] for pair in pairs) / 1e6 for i in (0, 1)]
            print(f"  {size} bytes, first {first:.3g} ms, second {second:.3g} ms (medians)")
    memory = report["memory"]
    print(
        "\nPeak RSS in MiB for",
        memory["suite"],
        "one reader, unsigned. Inputs in bytes",
        *memory["plain_bytes"],
    )
    for lang, ops in memory["peak_rss"].items():
        for op, points in ops.items():
            print(lang, op, *[cell(p, "mib") for p in points], sep="  ")


if __name__ == "__main__":
    display(json.loads(Path(__file__).with_name("results.json").read_bytes()))
