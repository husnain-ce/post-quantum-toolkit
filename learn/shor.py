#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Shor's algorithm on a toy number, simulated on an ordinary computer.

  python3 shor.py [15|21] [--seed N]

A quantum computer with n qubits is described by 2^n complex numbers. For a few
qubits that list fits in memory, so we can follow every step exactly. For the
keys people really use, the list would be far too long for all the computers in
the world, which is why this program breaks nothing.
"""
import argparse
import cmath
import math
import random
from fractions import Fraction


class Register:
    """Qubits as a list of amplitudes. Qubit 0 is the lowest bit of the index."""

    def __init__(self, qubits):
        self.qubits = qubits
        self.amps = [0j] * (1 << qubits)
        self.amps[0] = 1 + 0j

    def hadamard(self, q):
        """Turn a definite 0 or 1 into an even mix of both."""
        bit, h = 1 << q, 1 / math.sqrt(2)
        for i in range(len(self.amps)):
            if not i & bit:
                a, b = self.amps[i], self.amps[i | bit]
                self.amps[i], self.amps[i | bit] = h * (a + b), h * (a - b)

    def phase(self, control, target, angle):
        """Rotate the amplitudes in which both qubits are 1."""
        both, turn = (1 << control) | (1 << target), cmath.exp(1j * angle)
        for i in range(len(self.amps)):
            if i & both == both:
                self.amps[i] *= turn

    def swap(self, p, q):
        for i in range(len(self.amps)):
            if i >> p & 1 and not i >> q & 1:
                j = i ^ (1 << p) ^ (1 << q)
                self.amps[i], self.amps[j] = self.amps[j], self.amps[i]

    def permute(self, rule):
        """Move each amplitude from index i to rule(i), which must be one to one."""
        moved = [0j] * len(self.amps)
        for i, a in enumerate(self.amps):
            moved[rule(i)] = a
        self.amps = moved

    def chances(self, qubits):
        """The chance of reading each value in the lowest qubits."""
        out = [0.0] * (1 << qubits)
        for i, a in enumerate(self.amps):
            out[i & (len(out) - 1)] += abs(a) ** 2
        return out


def inverse_fourier(reg, qubits):
    """The quantum Fourier transform run backwards, gate by gate."""
    for q in range(qubits // 2):
        reg.swap(q, qubits - 1 - q)
    for q in range(qubits):
        for lower in range(q):
            reg.phase(lower, q, -math.pi / (1 << (q - lower)))
        reg.hadamard(q)


def period_chances(a, n):
    """What a measurement can show after one run of the quantum part."""
    work = n.bit_length()
    count = 2 * work
    reg = Register(count + work)
    reg.permute(lambda i: i ^ (1 << count))  # the work qubits start at 1
    for q in range(count):
        reg.hadamard(q)
    low = (1 << count) - 1

    # Multiply the work number by a^x mod n, for every x at once. Numbers from n
    # upwards never occur, and stay where they are so that the step can be undone.
    def multiply(i):
        x, y = i & low, i >> count
        return (y * pow(a, x, n) % n) << count | x if y < n else i

    reg.permute(multiply)
    inverse_fourier(reg, count)
    return reg.chances(count)


def period_from(reading, size, a, n):
    """Turn a reading near k/r of the range into the period r, if it can be."""
    r = Fraction(reading, size).limit_denominator(n - 1).denominator
    return r if pow(a, r, n) == 1 else None


def factor(n, rng, say=lambda *_: None):
    """Find two factors of n. A run can fail, and then it is done again."""
    cache = {}
    for attempt in range(1, 101):
        a = rng.randrange(2, n)
        if math.gcd(a, n) > 1:
            continue  # a lucky guess, and nothing quantum about it
        chances = cache.setdefault(a, None) or period_chances(a, n)
        cache[a] = chances
        reading = rng.choices(range(len(chances)), chances)[0]
        r = period_from(reading, len(chances), a, n)
        say(attempt, a, chances, reading, r)
        if r and r % 2 == 0 and pow(a, r // 2, n) != n - 1:
            p = math.gcd(pow(a, r // 2, n) - 1, n)
            return p, n // p
    raise RuntimeError("no factors in 100 runs")


def bars(chances, width=40):
    top = max(chances)
    for value, c in enumerate(chances):
        if c > top / 20:
            print(f"    {value:4d}  {c:5.1%}  {'#' * round(width * c / top)}")


def main():
    ap = argparse.ArgumentParser(description="Shor's algorithm on a toy number")
    ap.add_argument("n", type=int, nargs="?", default=15, choices=(15, 21))
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()

    def say(attempt, a, chances, reading, r):
        print(f"\nRun {attempt}: powers of {a}, modulo {args.n}")
        bars(chances)
        print(f"    measured {reading}: " + (f"the powers repeat every {r} steps" if r else "no use, try again"))

    p, q = factor(args.n, random.Random(args.seed), say)
    print(f"\n{args.n} = {p} x {q}")
    # A toy RSA key. Knowing p and q is enough to work out the secret half.
    phi = (p - 1) * (q - 1)
    public = 3 if args.n == 15 else 5
    secret, message = pow(public, -1, phi), 2
    sent = pow(message, public, args.n)
    print(f"Toy RSA key with n = {args.n}, public number {public}: "
          f"the message {message} was sent as {sent} and reads {pow(sent, secret, args.n)} again.")
    print(f"The secret number is {secret}. In a key this small it happens to equal the public one.")


if __name__ == "__main__":
    main()
