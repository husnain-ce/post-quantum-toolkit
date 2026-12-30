#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Grover's search on a toy lock, simulated on an ordinary computer.

  python3 grover.py [--bits 4..10] [--secret N]

The other quantum algorithm that matters for cryptography. It finds one right key
among N in about 0.8 * sqrt(N) steps, where trying them one by one takes N / 2 on
average. That is a real gain, and it is why this toolkit uses AES with 256 bits.
"""
import argparse
import math

from shor import Register


def best_steps(size):
    """Each step turns the state by the same angle. Stop closest to the target."""
    angle = math.asin(1 / math.sqrt(size))
    return max(1, round(math.pi / (4 * angle) - 0.5))


def step(reg, is_right):
    """One step: mark the right key, then mirror every amplitude at the average."""
    reg.amps = [-a if is_right(i) else a for i, a in enumerate(reg.amps)]
    mean = sum(reg.amps) / len(reg.amps)
    reg.amps = [2 * mean - a for a in reg.amps]


def search(bits, is_right, steps):
    """The chance of reading each key, after 0, 1, 2 ... steps."""
    reg = Register(bits)
    for q in range(bits):
        reg.hadamard(q)
    yield reg.chances(bits)
    for _ in range(steps):
        step(reg, is_right)
        yield reg.chances(bits)


def main():
    ap = argparse.ArgumentParser(description="Grover's search on a toy lock")
    ap.add_argument("--bits", type=int, default=6, choices=range(4, 11), metavar="4..10")
    ap.add_argument("--secret", type=int, default=42)
    args = ap.parse_args()
    size = 1 << args.bits
    secret = args.secret % size
    best = best_steps(size)

    print(f"A lock with {size} keys. The right one is {secret}, and the search does not know it.\n")
    # Twice the best number of steps, to show that more is not better.
    for n, chances in enumerate(search(args.bits, lambda key: key == secret, 2 * best)):
        note = "  <- stop here" if n == best else ""
        print(f"  {n:3d} steps  {chances[secret]:6.1%}  {'#' * round(40 * chances[secret])}{note}")

    print(f"\n{best} steps, against {size // 2} tries on average without a quantum computer.\n")
    print("  key bits   tries, one by one   steps with Grover")
    for bits in (128, 256):
        print(f"  {bits:8d}   {'2^' + str(bits - 1):>17}   {'2^%.1f' % (bits / 2 + math.log2(math.pi / 4)):>17}")
    print("\nThe steps have to be done one after another, on qubits that stay correct all the")
    print("way. At a billion steps a second, 2^127.7 of them take about 10^22 years.")


if __name__ == "__main__":
    main()
