# SPDX-License-Identifier: Apache-2.0 OR MIT
"""What a suite offers, and the two halves that each suite puts together."""

from dataclasses import dataclass
from typing import Protocol

from ..common import LABEL
from .hpke import Hpke, HpkePrivateKey, HpkePublicKey
from .symmetric import FileKeys, Hash, derive_file_keys


class CryptoFailure(Exception):
    """A check did not hold. The caller turns it into a plain failure."""


@dataclass(frozen=True, slots=True)
class Sizes:
    """Lengths in bytes, from the table in SPEC section 2."""

    decryption_seed: int
    encryption_key: int
    enc: int
    signing_seed: int
    verification_key: int
    signature: int
    tag: int


class ExchangeKeys(Protocol):
    """How a suite turns seeds and bytes into the keys that HPKE takes.

    Every method raises ValueError for input that SPEC section 3 rejects.
    """

    def new_seed(self) -> bytes: ...
    def private(self, seed: bytes) -> HpkePrivateKey: ...
    def public(self, key: bytes) -> HpkePublicKey: ...
    def public_bytes(self, seed: bytes) -> bytes: ...
    def check_enc(self, enc: bytes) -> None: ...


class SignatureScheme(Protocol):
    """How a suite signs the digest of a file.

    The methods that read a key raise ValueError if SPEC section 3 rejects it.
    """

    def new_seed(self) -> bytes: ...
    def public_bytes(self, seed: bytes) -> bytes: ...
    def check_public(self, key: bytes) -> None: ...
    def message(self, digest: bytes) -> bytes: ...
    def sign(self, seed: bytes, digest: bytes) -> bytes: ...
    def verify(self, key: bytes, digest: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True, slots=True)
class Suite:
    """A fixed choice of every algorithm. There is one instance for each suite."""

    name: str
    number: int
    sizes: Sizes
    exchange: ExchangeKeys
    hpke: Hpke
    signature: SignatureScheme
    hash: Hash

    def wrap(self, key: bytes, recipient_id: bytes, file_key: bytes) -> tuple[bytes, bytes]:
        """Encrypt a file key for one recipient. Returns ``enc`` and ``wrapped``."""
        sealed = self.hpke.seal(self.exchange.public(key), self._info(recipient_id), file_key)
        return sealed[: self.sizes.enc], sealed[self.sizes.enc :]

    def unwrap(self, seed: bytes, recipient_id: bytes, enc: bytes, wrapped: bytes) -> bytes:
        """Recover a file key, or raise CryptoFailure."""
        try:
            self.exchange.check_enc(enc)
        except ValueError:
            raise CryptoFailure from None
        file_key = self.hpke.open(
            self.exchange.private(seed), self._info(recipient_id), enc + wrapped
        )
        if file_key is None:
            raise CryptoFailure
        return file_key

    def file_keys(self, file_key: bytes, header: bytes) -> FileKeys:
        return derive_file_keys(self.hash, file_key, header)

    def _info(self, recipient_id: bytes) -> bytes:
        return LABEL + b" recipient" + self.number.to_bytes(2, "big") + recipient_id
