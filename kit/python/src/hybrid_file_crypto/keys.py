# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Typed keys, their text form and their identifiers (SPEC section 3)."""

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import ClassVar, Final, Generic, NoReturn, Self, TypeVar

from . import suites
from .common import LABEL, decode_text
from .errors import ErrorKind, HybridFileError, private_arguments

_CHECK = 4
_LINE = re.compile(r"hfc0\.([a-z-]+)\.([a-z0-9-]+)\.([A-Za-z0-9_-]+)")


@dataclass(frozen=True, slots=True, repr=False)
class _PublicKey:
    """The public half of a key: safe to print, share and compare."""

    suite: str
    key: bytes
    id: bytes = field(init=False, compare=False)

    KIND: ClassVar[str]
    _ID_LABEL: ClassVar[bytes]

    def __post_init__(self) -> None:
        suite = _suite(self.suite)
        if not isinstance(self.key, bytes) or not self._is_valid(suite):
            _bad("The public key is not valid. Ask its owner for a fresh copy.")
        number = suite.number.to_bytes(2, "big")
        key_id = suites.sha256(LABEL + self._ID_LABEL + number + self.key)
        object.__setattr__(self, "id", key_id)

    def _is_valid(self, suite: suites.Suite) -> bool:
        raise NotImplementedError

    @classmethod
    @private_arguments
    def parse(cls, text: str | bytes) -> Self:
        """Read a key file with this kind of key, or raise bad-key."""
        return cls(*_read(text, cls.KIND))

    def to_text(self) -> str:
        """Return the public key as one line of text for sharing."""
        return _encode(self.KIND, self.suite, self.key)

    def __repr__(self) -> str:
        return _describe(self, self.suite, self.id)


class EncryptionKey(_PublicKey):
    """Lets anyone make files that one recipient can open."""

    __slots__ = ()
    KIND = "public-encryption"
    _ID_LABEL = b" recipient"

    def _is_valid(self, suite: suites.Suite) -> bool:
        if len(self.key) != suite.sizes.encryption_key:
            return False
        try:
            suite.exchange.public(self.key)
        except ValueError:
            return False
        return True


class VerificationKey(_PublicKey):
    """Lets anyone check the signatures of one signer."""

    __slots__ = ()
    KIND = "public-verification"
    _ID_LABEL = b" signer"

    def _is_valid(self, suite: suites.Suite) -> bool:
        if len(self.key) != suite.sizes.verification_key:
            return False
        try:
            suite.signature.check_public(self.key)
        except ValueError:
            return False
        return True


_Public = TypeVar("_Public", EncryptionKey, VerificationKey)


class _SecretKey(Generic[_Public]):
    """A seed that shows itself only in ``secret_text``.

    This is not a dataclass, because tools that walk through the fields of one
    would copy the seed into logs.
    """

    __slots__ = ("_public", "_seed")
    KIND: ClassVar[str]

    @private_arguments
    def __init__(self, suite: str, seed: bytes) -> None:
        try:
            public = self._derive(_suite(suite), seed)
        except ValueError:
            public = None
        if public is None:
            _bad("The secret key is not valid. Restore the key file from a good copy.")
        self._public: _Public = public
        self._seed = seed

    @classmethod
    def generate(cls, suite: str) -> Self:
        """Make a fresh key from the system's random generator."""
        chosen = suites.find(suite)
        if chosen is None:
            names = ", ".join(known.name for known in suites.SUITES)
            raise HybridFileError(ErrorKind.BAD_ARGUMENT, f"Choose one of the suites {names}.")
        return cls(suite, cls._new_seed(chosen))

    @classmethod
    @private_arguments
    def parse(cls, text: str | bytes) -> Self:
        """Read a key file with this kind of key, or raise bad-key."""
        return cls(*_read(text, cls.KIND))

    @staticmethod
    def _new_seed(suite: suites.Suite) -> bytes:
        raise NotImplementedError

    @staticmethod
    def _derive(suite: suites.Suite, seed: bytes) -> _Public | None:
        """The public half, or None for a seed of the wrong length."""
        raise NotImplementedError

    @property
    def public(self) -> _Public:
        """The encryption or verification key to share."""
        return self._public

    @property
    def suite(self) -> str:
        """The suite name to use in the policy."""
        return self._public.suite

    @property
    def id(self) -> bytes:
        """The 32-byte identifier of the public key."""
        return self._public.id

    def secret_text(self) -> str:
        """The key itself. Whoever reads this text has the key."""
        return _encode(self.KIND, self.suite, self._seed)

    def __eq__(self, other: object) -> bool:
        # Compare the public identities without comparing secret bytes.
        return isinstance(other, _SecretKey) and self._public == other._public

    def __hash__(self) -> int:
        return hash(self._public)

    def __repr__(self) -> str:
        return _describe(self, self.suite, self.id)

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("Secret keys are not serialised. Call secret_text() to store one.")

    def __getstate__(self) -> NoReturn:
        raise TypeError("Secret keys are not serialised. Call secret_text() to store one.")


class DecryptionKey(_SecretKey[EncryptionKey]):
    """Open files made for this recipient. Use generate(suite) or parse(text)."""

    __slots__ = ()
    KIND = "secret-decryption"

    @staticmethod
    def _new_seed(suite: suites.Suite) -> bytes:
        return suite.exchange.new_seed()

    @staticmethod
    def _derive(suite: suites.Suite, seed: bytes) -> EncryptionKey | None:
        if not isinstance(seed, bytes) or len(seed) != suite.sizes.decryption_seed:
            return None
        return EncryptionKey(suite.name, suite.exchange.public_bytes(seed))


class SigningKey(_SecretKey[VerificationKey]):
    """Sign files for a purpose that requires it. Use generate(suite) or parse(text)."""

    __slots__ = ()
    KIND = "secret-signing"

    @staticmethod
    def _new_seed(suite: suites.Suite) -> bytes:
        return suite.signature.new_seed()

    @staticmethod
    def _derive(suite: suites.Suite, seed: bytes) -> VerificationKey | None:
        if not isinstance(seed, bytes) or len(seed) != suite.sizes.signing_seed:
            return None
        return VerificationKey(suite.name, suite.signature.public_bytes(seed))


AnyKey = EncryptionKey | DecryptionKey | VerificationKey | SigningKey

_CLASSES: Final[dict[str, type[AnyKey]]] = {
    EncryptionKey.KIND: EncryptionKey,
    DecryptionKey.KIND: DecryptionKey,
    VerificationKey.KIND: VerificationKey,
    SigningKey.KIND: SigningKey,
}


@private_arguments
def parse_key(text: str | bytes) -> AnyKey:
    """Read a key file with a key of any kind, or raise bad-key."""
    kind, suite, key = _decode(text)
    return _CLASSES[kind](suite, key)


def wrap(key: EncryptionKey, file_key: bytes) -> tuple[bytes, bytes]:
    """Encrypt a file key for one recipient. Raises ValueError for a hostile key."""
    return suites.by_name(key.suite).wrap(key.key, key.id, file_key)


def unwrap(key: DecryptionKey, enc: bytes, wrapped: bytes) -> bytes:
    """Recover a file key, or raise CryptoFailure."""
    return suites.by_name(key.suite).unwrap(key._seed, key.id, enc, wrapped)


def sign(key: SigningKey, digest: bytes) -> bytes:
    return suites.by_name(key.suite).signature.sign(key._seed, digest)


def verify(key: VerificationKey, digest: bytes, signature: bytes) -> bool:
    return suites.by_name(key.suite).signature.verify(key.key, digest, signature)


def _suite(name: str) -> suites.Suite:
    suite = suites.find(name)
    if suite is None:
        _bad("The key names a suite that does not exist. Check that the text is complete.")
    return suite


def _read(text: str | bytes, wanted: str) -> tuple[str, bytes]:
    kind, suite, key = _decode(text)
    if kind != wanted:
        _bad(f"This is a {kind} key. Give a {wanted} key here.")
    return suite, key


def _encode(kind: str, suite: str, key: bytes) -> str:
    prefix = f"hfc0.{kind}.{suite}."
    check = suites.sha256(prefix.encode("ascii") + key)[:_CHECK]
    data = base64.urlsafe_b64encode(key + check)
    return prefix + data.rstrip(b"=").decode("ascii")


def _decode(text: str | bytes) -> tuple[str, str, bytes]:
    """Read the one key in a key file. The key class checks the length."""
    match = _LINE.fullmatch(_only_line(text))
    if match is None or match[1] not in _CLASSES:
        _bad("This is not a key. Check that the whole line was copied.")
    kind, suite, data = match.groups()
    try:
        raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    except binascii.Error:
        raw = b""
    key = raw[:-_CHECK]
    # Re-encoding checks the four bytes and the unused bits Python ignores.
    if _encode(kind, suite, key) != match[0]:
        _bad("The key has a typing mistake or is cut short. Copy it again.")
    return kind, suite, key


def _only_line(text: str | bytes) -> str:
    try:
        decoded = decode_text(text).replace("\r\n", "\n")
    except ValueError:
        decoded = "\r"
    lines = [line for line in decoded.split("\n") if line and not line.startswith("#")]
    if "\r" in decoded or len(lines) != 1:
        _bad("A key file is UTF-8 text with exactly one key on a line of its own.")
    return lines[0]


def _describe(key: object, suite: str, key_id: bytes) -> str:
    return f"{type(key).__name__}(suite={suite!r}, id={key_id.hex()!r})"


def _bad(message: str) -> NoReturn:
    raise HybridFileError(ErrorKind.BAD_KEY, message)
