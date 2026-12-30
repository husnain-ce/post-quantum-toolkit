# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The first applicable rule wins, including when several inputs are wrong.

Use only public fixtures. Each batch has bounded size. Work is linear in
the total bytes generated and space is independent of the number of batches.
"""

import json
import random
import subprocess
import sys
from collections import Counter
from itertools import chain, islice
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agree"))
from cases import Case, from_vector, regressions
from drivers import frame, normalize
from texts import key_cases, policy_cases


def open_cases(rng, vectors):
    # Use real one-byte files. The expected answer depends on the edits,
    # without parsing a header or consulting any reader.
    samples = {c["id"]: c for c in vectors["open_cases"]}
    for i in range(4096):
        suite = f"s{rng.randint(1, 3)}"
        signed = rng.choice([True, False])
        name = suite + ("-signed-1" if signed else "-unsigned-1")
        base = from_vector("§7", dict(open_cases=[samples[name]], policies=vectors["policies"]))
        r = base.request.copy()
        unknown = rng.randrange(8) == 0
        if unknown:
            r["purpose"] = "absent"
        wrong_key = rng.randrange(4) == 0
        if wrong_key:
            r["key"] = suite + "-carol"
        if rng.randrange(4) == 0:
            r["signers"] = [suite + "-other-signer-pub"]
        if signed and rng.randrange(4) == 0:
            r["signers"] = []
        ahead = rng.choice([-300, 0, 299, 300, 301])
        r["now"] -= ahead
        r["limit"] = rng.choice([0, 1, 2, 65536, 65537, 1 << 32])
        edit = rng.randrange(16)
        if edit == 0:
            r["limit"] = 0
            r["file"] = bytes(131101)
        elif edit < 3:
            r["file"] = r["file"][: rng.randrange(55)]
        elif edit < 7:
            data = bytearray(r["file"])
            data[-1] ^= 1 << rng.randrange(8)
            r["file"] = bytes(data)

        if not unknown and not signed and r["signers"]:
            want = "bad-argument"
        elif edit == 0:
            want = "too-large"
        elif edit < 3:
            want = "bad-file"
        elif r["limit"] == 0:
            want = "too-large"
        elif unknown or ahead > 300 or r["signers"] != base.request["signers"]:
            want = "not-allowed"
        elif signed and edit < 7:
            want = "failed"
        elif wrong_key:
            want = "no-key"
        elif edit < 7:
            want = "failed"
        else:
            want = base.want
        yield Case(f"{name}-{i}", "§7", want, r)


def encode(case, keys):
    r = case.request
    if r["op"] == "open":
        r = dict(r, key=keys[r["key"]], signers=[keys[k] for k in r["signers"]])
    return frame(r)


def run(reader, path, seed):
    vectors = json.loads(Path(path).read_text(encoding="utf-8"))
    rng = random.Random(seed)
    cases = chain(
        regressions(vectors), policy_cases(rng), key_cases(rng, vectors), open_cases(rng, vectors)
    )
    counts = Counter()
    while batch := list(islice(cases, 64)):
        data = b"".join(encode(c, vectors["keys"]) for c in batch)
        result = subprocess.run([reader, "--cases"], input=data, stdout=subprocess.PIPE, check=True)
        lines = result.stdout.decode("ascii").splitlines()
        if len(lines) != len(batch):
            raise SystemExit(f"seed {seed}, incomplete batch starting at {batch[0].name}")
        for case, line in zip(batch, lines, strict=True):
            answer = normalize(case.request["op"], line)
            if answer != case.want:
                raise SystemExit(f"seed {seed}, {case.name} expected {case.want}, got {answer}")
            counts[case.want.split()[0]] += 1
    if set(counts) != {
        "ok",
        "bad-key",
        "bad-policy",
        "bad-argument",
        "too-large",
        "bad-file",
        "not-allowed",
        "no-key",
        "failed",
    }:
        raise SystemExit(f"seed {seed} missed an outcome")
    print(f"seed {seed}, {sum(counts.values())} cases, all {len(counts)} outcomes matched")


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2], int(sys.argv[3]))
