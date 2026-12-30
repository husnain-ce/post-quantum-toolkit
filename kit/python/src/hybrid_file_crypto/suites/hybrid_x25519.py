# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Suite 1: ML-KEM-768 with X25519 (X-Wing), and ML-DSA-65 with Ed25519."""

import hashlib
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.hpke import MLKEM768X25519PrivateKey, MLKEM768X25519PublicKey

from .hpke import KDF, KEM, Hpke
from .interface import Sizes, Suite
from .signatures import ML_DSA_65, Composite
from .symmetric import Hash, random_bytes

_KEM_KEY = 1184
_KEM_CIPHERTEXT = 1088
_FIELD_PRIME = 2**255 - 19


class _Exchange:
    def new_seed(self) -> bytes:
        return random_bytes(32)

    def private(self, seed: bytes) -> MLKEM768X25519PrivateKey:
        return MLKEM768X25519PrivateKey(*self._halves(seed))

    def public(self, key: bytes) -> MLKEM768X25519PublicKey:
        return MLKEM768X25519PublicKey(
            MLKEM768PublicKey.from_public_bytes(key[:_KEM_KEY]),
            _x25519_public(key[_KEM_KEY:]),
        )

    def public_bytes(self, seed: bytes) -> bytes:
        ml_kem, x25519 = self._halves(seed)
        return ml_kem.public_key().public_bytes_raw() + x25519.public_key().public_bytes_raw()

    def check_enc(self, enc: bytes) -> None:
        _x25519_public(enc[_KEM_CIPHERTEXT:])

    def _halves(self, seed: bytes) -> tuple[MLKEM768PrivateKey, X25519PrivateKey]:
        expanded = hashlib.shake_256(seed).digest(96)
        return (
            MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
            X25519PrivateKey.from_private_bytes(expanded[64:]),
        )


def _x25519_public(key: bytes) -> X25519PublicKey:
    # X25519 itself reduces such a number, and one key would have two forms.
    if int.from_bytes(key, "little") >= _FIELD_PRIME:
        raise ValueError("X25519 key out of range")
    return X25519PublicKey.from_public_bytes(key)


class _Ed25519:
    def new_seed(self) -> bytes:
        return random_bytes(32)

    def public_bytes(self, seed: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()

    def check_public(self, key: bytes) -> None:
        Ed25519PublicKey.from_public_bytes(key)

    def sign(self, seed: bytes, message: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(seed).sign(message)

    def verify(self, key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
        except InvalidSignature:
            return False
        return True


HYBRID_X25519: Final = Suite(
    name="hybrid-x25519",
    number=1,
    sizes=Sizes(
        decryption_seed=32,
        encryption_key=1216,
        enc=1120,
        signing_seed=64,
        verification_key=1984,
        signature=3373,
        tag=32,
    ),
    exchange=_Exchange(),
    hpke=Hpke(KEM.MLKEM768_X25519, KDF.HKDF_SHA256),
    signature=Composite(b"COMPSIG-MLDSA65-Ed25519-SHA512", ML_DSA_65, 3309, _Ed25519()),
    hash=Hash.SHA256,
)
