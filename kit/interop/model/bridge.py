# SPDX-License-Identifier: Apache-2.0 OR MIT
# Every reader owes one answer per row, even if all agree on a wrong answer.
# Linear work in the replies. Retain the smallest input per disagreement.
import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from time import monotonic

from corpus import KIT, NAMES, Call, Corpus
from coverage_check import cover
from prove import failures, prove, require
from readers import HERE, answers, build

READERS = {"go", "python", "typescript", "rust", "c"}


def expected(c, f, result, reader):
    if isinstance(result, str):
        return result
    records, header = result
    require(records == header, "mixed result")
    full = c.expected[header, f.signed]
    return " ".join(full.split()[:3]) if reader == "c" else full


class Comparison:
    def __init__(self):
        self.messages = {}
        self.examples = {}
        self.errors = 0

    def check(self, c, calls, results, replies):
        seen = set()
        for reader, lines in replies:
            require(reader not in seen, "duplicate reader", reader)
            seen.add(reader)
            for i, ((f, result), call, got) in enumerate(
                zip(results.items(), calls, lines, strict=True)
            ):
                want = expected(c, f, result, reader)
                if got.partition(" ")[0] == "failed" and reader != "c":
                    require(len(got) == 71, "missing error digest", reader)
                    # Error text can differ by language, never by cause.
                    if self.messages.setdefault(reader, got) == got:
                        got = "failed"
                if got != want:
                    self.record(c, call, f, reader, i, want, got)
        require(seen == READERS, "wrong set of readers", seen)

    def record(self, c, call, f, reader, i, want, got):
        self.errors += 1
        step = min(failures(f), default=(70, ""))[0]
        kind = (reader, step, want.partition(" ")[0], got.partition(" ")[0])
        rule = list(c.policies)[call.policy]
        file = c.data[call.file]
        size = len(file) + len(rule) + len(call.purpose) + len(c.texts[call.key])
        if call.trust:
            size += len(c.texts[call.trust])
        if kind not in self.examples or size < self.examples[kind][0]:
            self.examples[kind] = (
                size,
                dict(
                    reader=reader,
                    row=i,
                    suite=c.suite,
                    expected=want,
                    actual=got,
                    facts=f._asdict(),
                    policy=rule,
                    file=base64.b64encode(file).decode(),
                    purpose=call.purpose,
                    now=call.now,
                    limit=call.limit,
                    key=call.key,
                    signers=[call.trust] if call.trust else [],
                ),
            )

    def finish(self):
        for _, case in self.examples.values():
            print(json.dumps(case), file=sys.stderr)
        require(not self.errors, self.errors, "disagreements")
        require(self.messages.keys() == READERS - {"c"}, "missing failed messages")


def zero_limit(c):
    # Use exactly the same bytes for a positive control so a refusal
    # cannot mask a broken fixture.
    fragment = json.loads((HERE / "zero.json").read_text())
    (example,) = fragment["open_cases"]
    text = fragment["policies"][example["policy"]]
    data = base64.b64decode(example["file"], validate=True)
    require(len(data) == 1320 and example["max_plaintext"] == 0, "zero-limit witness")
    rule = c.policies.setdefault(text, len(c.policies))
    call = Call(
        len(c.data), rule, example["purpose"], example["key"], "", example["now"], 0
    )
    c.data.append(data)
    return [call._replace(limit=1), call]


def check_zero(c, replies):
    key = c.decrypt["s1-alice"]
    digest = f"ok 1 {hashlib.sha256(b'a').hexdigest()}"
    success = f"{digest} hybrid-x25519 {'aa' * 32} 1 1 a - {key.id.hex()}"
    kinds = {}
    for reader, lines in replies:
        got = lines.pop()
        want = digest if reader == "c" else success
        require(lines.pop() == want, "positive control", reader)
        required = want if reader == "go" else "too-large"
        require(got == required, "zero limit", reader, got)
        kinds[reader] = got.partition(" ")[0]
    require(kinds.keys() == READERS, kinds)
    print(
        "explicit limit 0 (1320 bytes): "
        + ", ".join(f"{name} {kind}" for name, kind in kinds.items())
    )


def main():
    start = monotonic()
    results = prove()
    texts = json.loads((KIT / "vectors/vectors.json").read_text())["keys"]
    judge = Comparison()
    with tempfile.TemporaryDirectory(dir=HERE) as name:
        folder = Path(name)
        build(folder)
        for index, suite in enumerate(NAMES):
            c = Corpus(index, texts)
            calls = cover(c, results)
            count = len(c.data)
            if index == 0:
                extra = zero_limit(c)
                replies = list(answers(folder, c, [*calls, *extra]))
                check_zero(c, replies)
            else:
                replies = answers(folder, c, calls)
            judge.check(c, calls, results, replies)
            print(f"{suite}: {count} files, {len(calls)} rows x {len(READERS)} readers", flush=True)
        judge.finish()
    total = len(results) * len(NAMES) * len(READERS)
    print(
        f"{total} comparisons, 0 disagreements at positive limits ({monotonic()-start:.2f}s)"
    )


if __name__ == "__main__":
    main()
