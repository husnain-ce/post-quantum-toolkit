# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Encrypt files with post-quantum and classical cryptography together.

The format is a draft. See the README for a complete example.
"""

import sys
from importlib.util import find_spec

if sys.version_info < (3, 11):  # noqa: UP036, pip checks this and a checkout does not
    raise ImportError("hybrid-file-crypto needs Python 3.11 or later.")

if find_spec("cryptography") is None:
    raise ImportError(
        "hybrid-file-crypto needs the package cryptography, version 49 or later. "
        "Install it with: python -m pip install 'cryptography>=49'"
    )

from .api import DEFAULT_MAX_PLAINTEXT, file_limit, inspect, open, seal
from .envelope import OpenedFile, UnverifiedHeader
from .errors import ErrorKind, HybridFileError, SelfTestError
from .keys import (
    AnyKey,
    DecryptionKey,
    EncryptionKey,
    SigningKey,
    VerificationKey,
    parse_key,
)
from .policy import Policy, Purpose
from .suites import UnsupportedAlgorithm

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_MAX_PLAINTEXT",
    "AnyKey",
    "DecryptionKey",
    "EncryptionKey",
    "ErrorKind",
    "HybridFileError",
    "OpenedFile",
    "Policy",
    "Purpose",
    "SelfTestError",
    "SigningKey",
    "UnsupportedAlgorithm",
    "UnverifiedHeader",
    "VerificationKey",
    "file_limit",
    "inspect",
    "open",
    "parse_key",
    "seal",
]
