# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run separately from discovery because this check needs several hundred MiB.

From kit/python run PYTHONPATH=src python -m tests.measure.
Peak allocations exclude the existing input and include the returned bytes.
"""

import hashlib
import time
import tracemalloc
from collections.abc import Callable
from typing import TypeVar

import hybrid_file_crypto as hfc

from .support import SETTINGS, Setting

T = TypeVar("T")
MIB = 1 << 20


def measure(operation: Callable[[bytes], T], data: bytes) -> T:
    tracemalloc.start()
    try:
        start = time.perf_counter()
        result = operation(data)
        elapsed = time.perf_counter() - start
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    print(f"{operation.__name__} {elapsed:.3f}s {peak / MIB:.1f} MiB", end="  ")
    return result


def run(setting: Setting) -> None:
    # Warm the keys and self-test before measuring either operation.
    setting.open(setting.seal(b""))
    print(setting.purpose, end="  ")
    content = bytes(range(256)) * MIB
    digest = hashlib.sha256(content).digest()
    file = measure(setting.seal, content)
    del content
    assert hfc.inspect(file).purpose == setting.purpose
    opened = measure(setting.open, file)
    assert len(opened.plaintext) == 256 * MIB
    assert hashlib.sha256(opened.plaintext).digest() == digest
    print("OK")


if __name__ == "__main__":
    for setting in SETTINGS:
        run(setting)
