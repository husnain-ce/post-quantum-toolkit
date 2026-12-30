# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Suite 3: ML-KEM-1024 and ML-DSA-87, with nothing classical beside them."""

from typing import Final

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey

from ..common import LABEL
from .hpke import KDF, KEM, Hpke
from .interface import Sizes, Suite
from .signatures import FILE_CONTEXT, ML_DSA_87, SEED
from .symmetric import Hash, random_bytes


class _Exchange:
    def new_seed(self) -> bytes:
        return random_bytes(64)

    def private(self, seed: bytes) -> MLKEM1024PrivateKey:
        return MLKEM1024PrivateKey.from_seed_bytes(seed)

    def public(self, key: bytes) -> MLKEM1024PublicKey:
        return MLKEM1024PublicKey.from_public_bytes(key)

    def public_bytes(self, seed: bytes) -> bytes:
        return self.private(seed).public_key().public_bytes_raw()

    def check_enc(self, enc: bytes) -> None:
        """Accept every value, because there is no classical public key in it."""


class _Signature:
    def new_seed(self) -> bytes:
        return random_bytes(SEED)

    def public_bytes(self, seed: bytes) -> bytes:
        return ML_DSA_87.public_bytes(seed)

    def check_public(self, key: bytes) -> None:
        ML_DSA_87.check_public(key)

    def message(self, digest: bytes) -> bytes:
        return LABEL + b" pure-1024" + digest

    def sign(self, seed: bytes, digest: bytes) -> bytes:
        return ML_DSA_87.sign(seed, self.message(digest), FILE_CONTEXT)

    def verify(self, key: bytes, digest: bytes, signature: bytes) -> bool:
        return ML_DSA_87.verify(key, self.message(digest), FILE_CONTEXT, signature)


PURE_1024: Final = Suite(
    name="pure-1024",
    number=3,
    sizes=Sizes(
        decryption_seed=64,
        encryption_key=1568,
        enc=1568,
        signing_seed=32,
        verification_key=2592,
        signature=4627,
        tag=48,
    ),
    exchange=_Exchange(),
    hpke=Hpke(KEM.MLKEM1024, KDF.HKDF_SHA384),
    signature=_Signature(),
    hash=Hash.SHA384,
)
