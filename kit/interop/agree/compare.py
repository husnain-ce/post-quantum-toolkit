# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Every reader answers to the case, including when all four agree. Keep one
small witness per disagreement and stream all occurrences. For n cases and
d distinct disagreements this takes O(n) comparisons and O(d) stored cases.
"""

import json
import sys
from collections import Counter
from time import monotonic

from cases import STEP0, STEP6
from drivers import WRITERS
from reduce_case import reduce_case


def mismatch(case, answers):
    if set(answers) != {*WRITERS, "c"}:
        raise RuntimeError("expected four reader results")
    return {name: got for name, got in answers.items() if got != case.want}


def fingerprint(case, wrong):
    # Group different plaintexts that expose the same refusal or acceptance.
    # A wrong digest on success is distinct from refusing the file altogether.
    return (
        case.request["op"],
        case.section,
        case.want.split()[0],
        tuple(sorted((k, v.split()[0]) for k, v in wrong.items())),
    )


def weight(case):
    return len(serialize(case).encode())


def serialize(case, key_set=None):
    fragment = {"section": case.section, **case.vector()}
    if key_set and case.request["op"] == "open":
        fragment["keys_sha256"] = key_set
    return json.dumps(fragment, separators=(",", ":"))


class Comparison:
    def __init__(self, read, log=sys.stderr, output=sys.stdout, key_set=None):
        self.read = read
        self.key_set = key_set
        self.log = log
        self.output = output
        self.counts = Counter()
        self.sections = Counter()
        self.errors = Counter()
        self.witnesses = {}

    def check(self, case):
        wrong = mismatch(case, self.read(case.request))
        self.counts[case.request["op"]] += 1
        self.sections[case.section] += 1
        if not wrong:
            return
        self.errors[case.section] += 1
        result = ", ".join(f"{name} gave {answer}" for name, answer in wrong.items())
        print(f"{case.name} {case.section} expected {case.want}, {result}", file=self.log)
        key = fingerprint(case, wrong)
        if key not in self.witnesses or weight(case) < weight(self.witnesses[key]):
            self.witnesses[key] = case

    def finish(self, deadline):
        if not self.counts:
            raise ValueError("no cases ran")
        for key, case in self.witnesses.items():

            def same_failure(candidate, key=key):
                wrong = mismatch(candidate, self.read(candidate.request))
                return fingerprint(candidate, wrong) == key

            reduced = reduce_case(case, same_failure, min(deadline, monotonic() + 2))
            print(
                f"vector {reduced.name} ({weight(case)} to {weight(reduced)} bytes)", file=self.log
            )
            print(serialize(reduced, self.key_set), file=self.output)
        for section in (STEP0, STEP6):
            if self.sections[section]:
                print(
                    f"{section}  {self.errors[section]}/{self.sections[section]} disagreements",
                    file=self.log,
                )
        print(
            f"{self.counts.total()} cases ({self.counts['policy']} policy, "
            f"{self.counts['key']} key, {self.counts['open']} open), "
            f"{self.errors.total()} disagreements, {len(self.witnesses)} witnesses",
            file=self.log,
        )
        return int(bool(self.errors))
