# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Predictions independent of the three libraries."""

from itertools import product
from random import Random
from statistics import quantiles

# SPEC sections 2, 5 and 6. Each row gives enc, header tag and signature bytes.
WIDTHS = {
    "hybrid-x25519": (1120, 32, 3309 + 64),
    "hybrid-p384": (1665, 48, 4627 + 96),
    "pure-1024": (1568, 48, 4627),
}
SUITES = tuple(WIDTHS)
PURPOSE = "archive"


def file_size(
    suite: str, n: int, recipients: int, signed: bool, purpose_bytes: int = len(PURPOSE)
) -> int:
    """Count each byte once, including one record for empty input. O(1) time and space."""
    if not (0 <= n <= 2**32 and 1 <= recipients <= 64 and 1 <= purpose_bytes <= 63):
        raise ValueError("Outside the version 0 limits")
    enc, tag, signature = WIDTHS[suite]
    fixed = 3 + 1 + 2 + 32 + 8 + 8 + 1 + 1 + 2
    header = fixed + purpose_bytes + recipients * (32 + enc + 48)
    records = max(1, (n + 65535) // 65536)
    return header + tag + n + records * (12 + 16) + (32 + signature if signed else 0)


def check_sizes(case, sizes, samples):
    suite, count, signed = case
    observed = []
    for n, sample in zip(sizes, samples, strict=True):
        expected = n + 16 if suite == "aes" else file_size(suite, n, count, signed)
        if (sample["size"], sample["wire"]) != (n, expected):
            raise ValueError(f"{case}, {n} input bytes, expected {expected} bytes, got {sample}")
        observed.append(sample["wire"])
    return observed


MIB = 1024**2
LANGUAGES = ("go", "python", "typescript")
SIZES = (1024, MIB, 8 * MIB, 64 * MIB)
SEED = 140


def rotate(offset):
    start = offset % len(LANGUAGES)
    return LANGUAGES[start:] + LANGUAGES[:start]


def schedule(quick):
    """Each case sees each language first equally often. O(cases * sizes) per round."""
    cases = list(product(SUITES, (1, 64), (False, True)))
    if quick:
        cases = [(SUITES[0], 1, False), (SUITES[1], 64, True), (SUITES[2], 1, True)]
    cases.append(("aes", 0, False))
    offsets = {case: i for i, case in enumerate(cases)}
    rng = Random(SEED)  # Only the running order. The libraries draw their own keys.
    orders = {}
    for index in range(3 if quick else 9):
        rng.shuffle(cases)
        blocks = []
        for case in cases:
            # Balance first use and reuse of large allocations over four rounds.
            if index % len(SIZES) == 0:
                orders[case] = rng.sample(SIZES, len(SIZES))
            sizes = orders[case]
            blocks.append((case, sizes, rotate(index + offsets[case])))
            orders[case] = sizes[1:] + sizes[:1]
        yield blocks


def summary(samples):
    if len(samples) < 3 or any(type(t) is not int or t <= 0 for t in samples):
        raise ValueError("Expected at least three positive integer times")
    q1, middle, q3 = quantiles(samples, n=4, method="inclusive")
    return dict(samples_ns=samples, median_ms=middle / 1e6, q1_ms=q1 / 1e6, q3_ms=q3 / 1e6)


def peaks(samples):
    q1, middle, q3 = quantiles(samples, n=4, method="inclusive")
    return dict(samples_bytes=samples, median_mib=middle / MIB, q1_mib=q1 / MIB, q3_mib=q3 / MIB)


def fit(sizes, points):
    """Minimise squared relative errors so 64 MiB cannot drown out fixed costs.

    The weights give the same penalty for missing any median by 10 percent.
    Each point enters exactly once. O(sizes) time and space including residuals.
    """
    x = [n / MIB for n in sizes]
    y = [p["median_ms"] for p in points]
    weights = [1 / t**2 for t in y]

    def mean(values):
        return sum(w * v for w, v in zip(weights, values, strict=True)) / sum(weights)

    mx, my = mean(x), mean(y)
    xy = mean([(a - mx) * (b - my) for a, b in zip(x, y, strict=True)])
    slope = xy / mean([(a - mx) ** 2 for a in x])
    fixed = my - slope * mx
    errors = [b - (fixed + slope * a) for a, b in zip(x, y, strict=True)]
    misses = [
        n
        for n, err, p in zip(sizes, errors, points, strict=True)
        if abs(err) > max(0.15 * p["median_ms"], p["q3_ms"] - p["q1_ms"])
    ]
    return dict(
        fixed_ms=round(fixed, 9),
        ms_per_mib=round(slope, 9),
        residual_ms=[round(e, 9) for e in errors],
        miss_bytes=misses,
        fits=not misses and min(fixed, slope) >= 0,
    )


def describe(groups):
    rows = []
    for (lang, (suite, count, signed)), values in sorted(groups.items()):
        row = dict(language=lang, suite=suite, recipients=count, signed=signed)
        row["wire_bytes"] = [values["wire", n][0] for n in SIZES]
        if count:
            row["make_readers"] = summary(values["reader_ns"])
        if signed:
            row["make_signer"] = summary(values["signer_ns"])
        for op in ("seal", "open"):
            points = [summary(values[op, n]) for n in SIZES]
            row[op] = dict(times=points, fit=fit(SIZES, points))
        rows.append(row)
    return rows
