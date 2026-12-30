# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Single-shot HPKE in base mode (RFC 9180), as the vendor's library does it."""

from dataclasses import dataclass
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem

HpkePrivateKey = (
    hpke.MLKEM768X25519PrivateKey | hpke.MLKEM1024P384PrivateKey | mlkem.MLKEM1024PrivateKey
)
HpkePublicKey = (
    hpke.MLKEM768X25519PublicKey | hpke.MLKEM1024P384PublicKey | mlkem.MLKEM1024PublicKey
)

KEM: Final = hpke.KEM
KDF: Final = hpke.KDF


@dataclass(frozen=True, slots=True)
class Hpke:
    """HPKE with one fixed key exchange and hash, and always AES-256-GCM."""

    kem: hpke.KEM
    kdf: hpke.KDF

    def seal(self, key: HpkePublicKey, info: bytes, plaintext: bytes) -> bytes:
        """Return ``enc`` followed by the ciphertext.

        Raises ValueError if the X25519 half of the key gives an all-zero secret.
        """
        return self._suite().encrypt(plaintext, key, info)

    def open(self, key: HpkePrivateKey, info: bytes, sealed: bytes) -> bytes | None:
        """Return the plaintext, or None if any part of the exchange fails."""
        try:
            return self._suite().decrypt(sealed, key, info)
        except (InvalidTag, ValueError):
            return None

    def _suite(self) -> hpke.Suite:
        return hpke.Suite(self.kem, self.kdf, hpke.AEAD.AES_256_GCM)
