# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compare five readers on generated version 0 inputs, using public test keys only."""

import argparse
import hashlib
import json
import math
import os
import random
import secrets
import signal
import subprocess
import sys
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from time import monotonic

from cases import STEP6, from_vector, regressions
from compare import Comparison, serialize
from drivers import KIT, drivers, rust_driver
from files import file_cases
from texts import key_cases, policy_cases


def generate(seed, vectors, seal, repeat):
    rng = random.Random(seed)
    fixed = list(regressions(vectors))
    if sum(c.section == STEP6 for c in fixed) != 2:
        print(
            "Missing one or both §7 step 6 X25519 regression vectors. "
            "A changed header alone cannot isolate this rule.",
            file=sys.stderr,
        )
    for case in fixed:
        yield replace(case, name="fixed-" + case.name)
    cycle = 0
    while True:
        for group in (policy_cases(rng), key_cases(rng, vectors), file_cases(rng, seal, cycle)):
            for case in group:
                yield replace(case, name=f"seed-{seed}-{cycle}-{case.name}")
        cycle += 1
        if not repeat:
            return


def replay(path, key_set):
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            fragment = json.loads(line)
            if "open_cases" in fragment and fragment.get("keys_sha256") != key_set:
                raise ValueError("replay needs the original public test keys (check --vectors)")
            yield from_vector(fragment["section"], fragment)


def run(args):
    start = monotonic()
    vectors = json.loads(args.vectors.read_text(encoding="utf-8"))
    if vectors["format"] != "hybrid-file-crypto/v0 vectors":
        raise ValueError("wrong vector format")
    if not args.replay:
        seed = args.seed if args.seed is not None else secrets.randbits(64)
        print(f"seed {seed}", file=sys.stderr, flush=True)

    # The same fixture names can refer to different test keys in another checkout.
    key_set = hashlib.sha256(json.dumps(vectors["keys"], sort_keys=True).encode()).hexdigest()
    with drivers(vectors["keys"]) as pool:
        comparison = Comparison(pool.read, key_set=key_set)
        cases = (
            replay(args.replay, key_set)
            if args.replay
            else generate(seed, vectors, pool.seal, args.minutes is not None)
        )
        stop = start + args.minutes * 60 if args.minutes else None
        with args.record.open("x", encoding="utf-8") if args.record else nullcontext() as record:
            for case in cases:
                if record:
                    print(serialize(case, key_set), file=record)
                comparison.check(case)
                if stop and monotonic() >= stop:
                    break
        deadline = stop + 3 if stop else start + 55
        return comparison.finish(deadline)


def timeout(_signum, _frame):
    raise TimeoutError("comparison timed out before completion")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vectors", type=Path, default=os.environ.get("HFC_VECTORS", KIT / "vectors/vectors.json")
    )
    parser.add_argument("--seed", type=int, help="repeat the same choices of cases and plaintexts")
    parser.add_argument("--minutes", type=float, help="repeat generation for this many minutes")
    parser.add_argument("--record", type=Path, help="save exact cases to an unused JSONL path")
    parser.add_argument("--replay", type=Path, help="check saved JSONL cases or reduced witnesses")
    args = parser.parse_args()
    if args.minutes is not None and (not math.isfinite(args.minutes) or args.minutes <= 0):
        parser.error("--minutes must be positive and finite")
    if args.replay and (args.minutes is not None or args.seed is not None or args.record):
        parser.error("--replay only takes --vectors")
    try:
        # Outside the time limit, because only the first run pays for it.
        rust_driver()
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"comparison incomplete ({exc})", file=sys.stderr)
        return 2
    signal.signal(signal.SIGALRM, timeout)
    if not args.replay:
        signal.setitimer(signal.ITIMER_REAL, 58 if not args.minutes else 60 * args.minutes + 8)
    try:
        return run(args)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"comparison incomplete ({exc})", file=sys.stderr)
        return 2
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == "__main__":
    sys.exit(main())
