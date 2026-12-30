#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
import math
import unittest

from grover import best_steps, search


class Grover(unittest.TestCase):
    def test_chance_follows_the_formula(self):
        # After k steps the chance is sin((2k + 1) * angle)^2, with sin(angle) = 1/sqrt(N).
        for bits in (4, 7):
            angle = math.asin(2 ** (-bits / 2))
            for k, chances in enumerate(search(bits, lambda key: key == 5, 20)):
                self.assertAlmostEqual(chances[5], math.sin((2 * k + 1) * angle) ** 2, places=9)
                self.assertAlmostEqual(sum(chances), 1, places=9)

    def test_best_number_of_steps_is_the_first_peak(self):
        for bits in range(4, 9):
            best = best_steps(1 << bits)
            chances = [c[3] for c in search(bits, lambda key: key == 3, best + 1)]
            self.assertEqual(chances.index(max(chances)), best)
            self.assertGreater(chances[best], 0.96)

    def test_every_key_can_be_found(self):
        for secret in range(16):
            *_, last = search(4, lambda key: key == secret, best_steps(16))
            self.assertEqual(last.index(max(last)), secret)


if __name__ == "__main__":
    unittest.main()
