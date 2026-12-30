# SPDX-License-Identifier: Apache-2.0 OR MIT
"""python3 test_shor.py"""
import cmath
import math
import random
import unittest

import shor


class Quantum(unittest.TestCase):
    def random_register(self, qubits, rng):
        reg = shor.Register(qubits)
        amps = [complex(rng.gauss(0, 1), rng.gauss(0, 1)) for _ in reg.amps]
        size = math.sqrt(sum(abs(a) ** 2 for a in amps))
        reg.amps = [a / size for a in amps]
        return reg

    def test_gates_keep_the_total_chance(self):
        reg = self.random_register(5, random.Random(1))
        for step in (lambda: reg.hadamard(2), lambda: reg.phase(0, 3, 0.7), lambda: reg.swap(1, 4),
                     lambda: reg.permute(lambda i: i ^ 5), lambda: shor.inverse_fourier(reg, 5)):
            step()
            self.assertAlmostEqual(sum(abs(a) ** 2 for a in reg.amps), 1)

    def test_transform_matches_its_definition(self):
        for qubits in range(1, 6):
            reg = self.random_register(qubits, random.Random(qubits))
            before, size = reg.amps[:], 1 << qubits
            shor.inverse_fourier(reg, qubits)
            for k in range(size):
                want = sum(x * cmath.exp(-2j * math.pi * j * k / size) for j, x in enumerate(before)) / math.sqrt(size)
                self.assertAlmostEqual(abs(reg.amps[k] - want), 0)

    def test_peaks_are_where_theory_says(self):
        # The powers of 7 modulo 15 repeat every 4 steps, so with 8 qubits the
        # only readings are the multiples of 256 / 4, equally likely.
        chances = shor.period_chances(7, 15)
        for value, c in enumerate(chances):
            self.assertAlmostEqual(c, 0.25 if value % 64 == 0 else 0)
        # A period of 6 does not divide 1024. The peaks are near k/6 of it.
        chances = shor.period_chances(2, 21)
        near = sum(c for v, c in enumerate(chances) if min(abs(v - k * 1024 / 6) for k in range(7)) <= 1)
        self.assertGreater(near, 0.8)

    def test_factors_for_many_seeds(self):
        for n, want in ((15, {3, 5}), (21, {3, 7})):
            for seed in range(8 if n == 15 else 3):
                self.assertEqual(set(shor.factor(n, random.Random(seed))), want)

    def test_a_useless_reading_is_not_used(self):
        self.assertIsNone(shor.period_from(0, 256, 7, 15))
        self.assertEqual(shor.period_from(64, 256, 7, 15), 4)
        runs = []
        for seed in range(12):
            shor.factor(15, random.Random(seed), lambda *step: runs.append(step))
        self.assertTrue(any(step[-1] is None or step[0] > 1 for step in runs))


if __name__ == "__main__":
    unittest.main()
