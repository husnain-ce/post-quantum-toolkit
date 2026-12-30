# SPDX-License-Identifier: Apache-2.0 OR MIT
"""ML-DSA with a context, alone or joined with a classical signature."""

import functools
import threading
from dataclasses import dataclass
from typing import Final, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from ..common import LABEL
from ..errors import SelfTestError
from .symmetric import random_bytes

SEED: Final = 32
FILE_CONTEXT: Final = LABEL + b" file"

_PrivateType = type[mldsa.MLDSA65PrivateKey] | type[mldsa.MLDSA87PrivateKey]
_PublicType = type[mldsa.MLDSA65PublicKey] | type[mldsa.MLDSA87PublicKey]


@dataclass(frozen=True, slots=True)
class MlDsa:
    """One parameter set of ML-DSA, in the pure form of FIPS 204."""

    private_type: _PrivateType
    public_type: _PublicType
    public_length: int

    def public_bytes(self, seed: bytes) -> bytes:
        return self.private_type.from_seed_bytes(seed).public_key().public_bytes_raw()

    def check_public(self, key: bytes) -> None:
        self.public_type.from_public_bytes(key)

    def sign(self, seed: bytes, message: bytes, context: bytes) -> bytes:
        require_contexts()
        return self.private_type.from_seed_bytes(seed).sign(message, context)

    def verify(self, key: bytes, message: bytes, context: bytes, signature: bytes) -> bool:
        require_contexts()
        return self.accepts(key, message, context, signature)

    def accepts(self, key: bytes, message: bytes, context: bytes, signature: bytes) -> bool:
        try:
            self.public_type.from_public_bytes(key).verify(signature, message, context)
        except InvalidSignature:
            return False
        return True

    def separates_contexts(self) -> bool:
        """True if a signature made for one context is refused for another."""
        seed = random_bytes(SEED)
        key = self.public_bytes(seed)
        signature = self.private_type.from_seed_bytes(seed).sign(b"message", b"one")
        return self.accepts(key, b"message", b"one", signature) and not self.accepts(
            key, b"message", b"two", signature
        )


ML_DSA_65: Final = MlDsa(mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952)
ML_DSA_87: Final = MlDsa(mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592)
_SELF_TEST_LOCK = threading.Lock()


@functools.cache
def self_test() -> bool:
    """Try both parameter sets once, and remember the answer.

    A library that ignored the context would accept signatures made for other
    uses of a key, and nothing else here would notice.
    """
    return ML_DSA_65.separates_contexts() and ML_DSA_87.separates_contexts()


def require_contexts() -> None:
    # functools.cache allows concurrent misses to run the same check twice.
    with _SELF_TEST_LOCK:
        passed = self_test()
    if not passed:
        raise SelfTestError(
            "The installed cryptography package does not handle ML-DSA contexts correctly. "
            "Install another version of it."
        )


class ClassicalHalf(Protocol):
    """The classical signature that stands beside ML-DSA."""

    def new_seed(self) -> bytes: ...
    def public_bytes(self, seed: bytes) -> bytes: ...
    def check_public(self, key: bytes) -> None: ...
    def sign(self, seed: bytes, message: bytes) -> bytes: ...
    def verify(self, key: bytes, message: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True, slots=True)
class Composite:
    """Composite ML-DSA (RFC 10073). Both halves must hold."""

    label: bytes
    ml_dsa: MlDsa
    ml_dsa_signature: int
    classical: ClassicalHalf

    def new_seed(self) -> bytes:
        return random_bytes(SEED) + self.classical.new_seed()

    def public_bytes(self, seed: bytes) -> bytes:
        return self.ml_dsa.public_bytes(seed[:SEED]) + self.classical.public_bytes(seed[SEED:])

    def check_public(self, key: bytes) -> None:
        first, second = self._split_key(key)
        self.ml_dsa.check_public(first)
        self.classical.check_public(second)

    def message(self, digest: bytes) -> bytes:
        context = bytes([len(FILE_CONTEXT)]) + FILE_CONTEXT
        return b"CompositeAlgorithmSignatures2025" + self.label + context + digest

    def sign(self, seed: bytes, digest: bytes) -> bytes:
        message = self.message(digest)
        first = self.ml_dsa.sign(seed[:SEED], message, self.label)
        return first + self.classical.sign(seed[SEED:], message)

    def verify(self, key: bytes, digest: bytes, signature: bytes) -> bool:
        message = self.message(digest)
        first, second = self._split_key(key)
        cut = self.ml_dsa_signature
        return self.ml_dsa.verify(
            first, message, self.label, signature[:cut]
        ) and self.classical.verify(second, message, signature[cut:])

    def _split_key(self, key: bytes) -> tuple[bytes, bytes]:
        return key[: self.ml_dsa.public_length], key[self.ml_dsa.public_length :]
