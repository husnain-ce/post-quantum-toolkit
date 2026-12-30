# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Exercise the actual driver pipes, including one incorrect Python driver."""

import io
import json
import os
import random
import subprocess
import sys
import unittest
from time import monotonic

from cases import from_vector, regressions
from compare import Comparison, mismatch
from drivers import HERE, KIT, Drivers, drivers
from files import file_cases
from test_agree import fixtures
from texts import key_cases, policy_cases

# Exactly one of the three policies in the proof contains a doubled space.
FAULT = """
import driver
def wrong(r):
    if '  ' in r['text']:
        return 'ok'
    return driver.run(r)
driver.serve(wrong)
"""


class Readers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = fixtures()
        cls.pool = cls.enterClassContext(drivers(cls.vectors["keys"]))

    def test_one_wrong_driver_is_found_and_reduced(self):
        controls = {"policy-base", "policy-double", "policy-order"}
        batch = [c for c in policy_cases(random.Random(8)) if c.name in controls]
        self.assertEqual(len(batch), 3)
        for c in batch:
            self.assertFalse(mismatch(c, self.pool.read(c.request)))

        env = dict(os.environ, PYTHONPATH=str(KIT / "python/src"))
        with subprocess.Popen(
            [sys.executable, "-B", "-c", FAULT],
            cwd=HERE,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as faulty:
            readers = Drivers(self.pool.processes | {"python": faulty}, self.pool.keys)
            log, output = io.StringIO(), io.StringIO()
            judge = Comparison(readers.read, log, output)
            for c in batch:
                judge.check(c)
            self.assertEqual(judge.finish(monotonic() + 2), 1)
            self.assertEqual(judge.errors.total(), 1)
            self.assertIn("policy-double §4(2) expected bad-policy, python gave ok", log.getvalue())
            fragment = json.loads(output.getvalue())
            small = from_vector(fragment["section"], fragment)
            self.assertEqual(small.request["text"], "  ")
            self.assertEqual(mismatch(small, readers.read(small.request)), {"python": "ok"})
            self.assertFalse(mismatch(small, self.pool.read(small.request)))
            faulty.stdin.close()
            self.assertEqual(faulty.wait(timeout=3), 0)

    def test_all_generated_texts(self):
        rng = random.Random(8)
        for group in (policy_cases(rng), key_cases(rng, self.vectors)):
            for case in group:
                self.assertFalse(mismatch(case, self.pool.read(case.request)), case.name)

    def test_writers_and_readers(self):
        for group in (regressions(self.vectors), file_cases(random.Random(8), self.pool.seal)):
            for case in group:
                self.assertFalse(mismatch(case, self.pool.read(case.request)), case.name)
