# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Rules that both files and policies follow, so that they cannot drift apart."""

import re
from typing import Final

LABEL: Final = b"hybrid-file-crypto/v0"

# Use JavaScript's largest safe integer so all readers agree.
MAX_NUMBER: Final = 2**53 - 1

ID_LENGTH: Final = 32
MAX_RECIPIENTS: Final = 64
PIECE: Final = 65536
MAX_PIECES: Final = 65536
MAX_PLAINTEXT: Final = PIECE * MAX_PIECES

_PURPOSE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")


def is_purpose_name(name: str) -> bool:
    # fullmatch, because "$" would accept a line feed at the end.
    return _PURPOSE.fullmatch(name) is not None


def is_number(value: object) -> bool:
    """True for a version or a time that every implementation can hold."""
    # bool is an int in Python, and True is not a sensible time.
    return type(value) is int and 1 <= value <= MAX_NUMBER


def decode_text(text: str | bytes, limit: int | None = None) -> str:
    """Check UTF-8 here. Key files and policies have different line endings.

    Raises ValueError for anything else, a lone surrogate in a str included.
    """
    if not isinstance(text, str | bytes):
        raise ValueError("neither str nor bytes")
    # One code point takes at least one byte. Bound the work before encoding.
    if limit is not None and len(text) > limit:
        raise ValueError("text too long")
    if isinstance(text, bytes):
        return text.decode("utf-8")
    size = len(text.encode("utf-8"))
    if limit is not None and size > limit:
        raise ValueError("text too long")
    return text
