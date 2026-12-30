# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The three suites. This folder holds the only code that calls cryptography."""

from typing import Final

from cryptography.exceptions import UnsupportedAlgorithm

from .hybrid_p384 import HYBRID_P384
from .hybrid_x25519 import HYBRID_X25519
from .interface import CryptoFailure, Sizes, Suite
from .pure_1024 import PURE_1024
from .symmetric import FileKeys, RecordCipher, body_digest, random_bytes, same_bytes, sha256

__all__ = [
    "SUITES",
    "CryptoFailure",
    "FileKeys",
    "RecordCipher",
    "Sizes",
    "Suite",
    "UnsupportedAlgorithm",
    "body_digest",
    "by_name",
    "by_number",
    "find",
    "random_bytes",
    "same_bytes",
    "sha256",
]

# In the order of their numbers, which is also the order in a policy.
SUITES: Final = (HYBRID_X25519, HYBRID_P384, PURE_1024)

_BY_NAME: Final = {suite.name: suite for suite in SUITES}
_BY_NUMBER: Final = {suite.number: suite for suite in SUITES}


def find(name: object) -> Suite | None:
    """Look up a name that came from outside, whatever its type."""
    return _BY_NAME.get(name) if isinstance(name, str) else None


def by_name(name: str) -> Suite:
    return _BY_NAME[name]


def by_number(number: int) -> Suite:
    return _BY_NUMBER[number]
