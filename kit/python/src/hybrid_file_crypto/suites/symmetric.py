# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Hashes, the keys inside a file, its records, and random bytes."""

import hashlib
import hmac
import os
from dataclasses import dataclass
from enum import Enum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..common import LABEL

_NONCE = 12


class Hash(Enum):
    """The hash of a suite, by the name that hashlib and hmac know."""

    SHA256 = "sha256"
    SHA384 = "sha384"


@dataclass(frozen=True, slots=True, repr=False)
class FileKeys:
    """What follows from a file key and a header. The repr shows neither value."""

    tag: bytes
    payload_key: bytes


def hkdf(algorithm: Hash, key: bytes, info: bytes) -> bytes:
    """Derive 32 bytes with an empty salt (RFC 5869)."""
    vendor = hashes.SHA256() if algorithm is Hash.SHA256 else hashes.SHA384()
    return HKDF(algorithm=vendor, length=32, salt=None, info=info).derive(key)


def derive_file_keys(algorithm: Hash, file_key: bytes, header: bytes) -> FileKeys:
    header_key = hkdf(algorithm, file_key, LABEL + b" header")
    tag = hmac.digest(header_key, header, algorithm.value)
    # The tag goes into the payload key, which ties the records to this header.
    return FileKeys(tag, hkdf(algorithm, file_key, LABEL + b" payload" + tag))


class RecordCipher:
    """Encrypts and decrypts the records of one file."""

    def __init__(self, payload_key: bytes) -> None:
        self._cipher = AESGCM(payload_key)

    def seal(self, piece: memoryview, associated: bytes) -> bytes:
        nonce = os.urandom(_NONCE)
        return nonce + self._cipher.encrypt(nonce, piece, associated)

    def open(self, record: memoryview, associated: bytes) -> bytes | None:
        try:
            return self._cipher.decrypt(record[:_NONCE], record[_NONCE:], associated)
        except InvalidTag:
            return None


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def body_digest(body: memoryview) -> bytes:
    return hashlib.sha512(body).digest()


def random_bytes(length: int) -> bytes:
    return os.urandom(length)


def same_bytes(first: bytes, second: bytes) -> bool:
    return hmac.compare_digest(first, second)
