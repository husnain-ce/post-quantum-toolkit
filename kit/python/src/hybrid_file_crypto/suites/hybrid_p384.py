# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Suite 2: ML-KEM-1024 with P-384, and ML-DSA-87 with ECDSA P-384."""

import hashlib
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.hpke import MLKEM1024P384PrivateKey, MLKEM1024P384PublicKey

from . import p384
from .hpke import KDF, KEM, Hpke
from .interface import Sizes, Suite
from .signatures import ML_DSA_87, Composite
from .symmetric import Hash, random_bytes

_KEM_KEY = 1568
_KEM_CIPHERTEXT = 1568
_HALF_ORDER = (p384.ORDER - 1) // 2


def _expand(seed: bytes) -> bytes:
    """64 bytes for ML-KEM, then 48 for P-384."""
    return hashlib.shake_256(seed).digest(112)


class _Exchange:
    def new_seed(self) -> bytes:
        while True:
            seed = random_bytes(32)
            # About one seed in 2^190 gives a P-384 number out of range.
            if p384.is_private_number(_expand(seed)[64:]):
                return seed

    def private(self, seed: bytes) -> MLKEM1024P384PrivateKey:
        return MLKEM1024P384PrivateKey(*self._halves(seed))

    def public(self, key: bytes) -> MLKEM1024P384PublicKey:
        return MLKEM1024P384PublicKey(
            MLKEM1024PublicKey.from_public_bytes(key[:_KEM_KEY]),
            p384.public_key(key[_KEM_KEY:]),
        )

    def public_bytes(self, seed: bytes) -> bytes:
        ml_kem, curve = self._halves(seed)
        return ml_kem.public_key().public_bytes_raw() + p384.point_bytes(curve.public_key())

    def check_enc(self, enc: bytes) -> None:
        p384.public_key(enc[_KEM_CIPHERTEXT:])

    def _halves(self, seed: bytes) -> tuple[MLKEM1024PrivateKey, ec.EllipticCurvePrivateKey]:
        expanded = _expand(seed)
        return (
            MLKEM1024PrivateKey.from_seed_bytes(expanded[:64]),
            p384.private_key(expanded[64:]),
        )


class _Ecdsa:
    def new_seed(self) -> bytes:
        return p384.new_number()

    def public_bytes(self, seed: bytes) -> bytes:
        return p384.point_bytes(p384.private_key(seed).public_key())

    def check_public(self, key: bytes) -> None:
        p384.public_key(key)

    def sign(self, seed: bytes, message: bytes) -> bytes:
        key = p384.private_key(seed)
        while True:
            r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA384())))
            # Half of all signatures have the larger s, which readers refuse.
            if s <= _HALF_ORDER:
                return r.to_bytes(p384.NUMBER, "big") + s.to_bytes(p384.NUMBER, "big")

    def verify(self, key: bytes, message: bytes, signature: bytes) -> bool:
        r = int.from_bytes(signature[: p384.NUMBER], "big")
        s = int.from_bytes(signature[p384.NUMBER :], "big")
        if not (1 <= r < p384.ORDER and 1 <= s <= _HALF_ORDER):
            return False
        try:
            p384.public_key(key).verify(
                encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384())
            )
        except InvalidSignature:
            return False
        return True


HYBRID_P384: Final = Suite(
    name="hybrid-p384",
    number=2,
    sizes=Sizes(
        decryption_seed=32,
        encryption_key=1665,
        enc=1665,
        signing_seed=80,
        verification_key=2689,
        signature=4723,
        tag=48,
    ),
    exchange=_Exchange(),
    hpke=Hpke(KEM.MLKEM1024_P384, KDF.HKDF_SHA384),
    signature=Composite(b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", ML_DSA_87, 4627, _Ecdsa()),
    hash=Hash.SHA384,
)
