# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Public file operations check the arguments and fill in defaults."""

import time
from collections.abc import Iterable
from typing import Final, NoReturn, TypeVar

from . import envelope
from .common import MAX_PLAINTEXT, MAX_RECIPIENTS, is_number
from .envelope import Data as Data
from .envelope import OpenedFile, UnverifiedHeader
from .errors import ErrorKind, HybridFileError, private_arguments
from .keys import DecryptionKey, EncryptionKey, SigningKey, VerificationKey
from .policy import Policy

DEFAULT_MAX_PLAINTEXT: Final = 256 * 1024 * 1024
# The year 9999 ends here. Above it, a caller has most likely given
# milliseconds, and a file from the future would look old.
_LAST_SECOND = 253402300799

_Item = TypeVar("_Item")


def file_limit(max_plaintext: int = DEFAULT_MAX_PLAINTEXT) -> int:
    """Read one byte beyond this size to detect an oversized file.

    Omit max_plaintext for 256 MiB. Zero permits only empty plaintext.
    """
    return envelope.file_limit(_limit(max_plaintext))


@private_arguments
def seal(
    plaintext: Data,
    *,
    policy: Policy,
    purpose: str,
    recipients: Iterable[EncryptionKey],
    signing_key: SigningKey | None = None,
    now: int | None = None,
    max_plaintext: int = DEFAULT_MAX_PLAINTEXT,
) -> bytes:
    """Encrypt data for the recipients, as the policy says for this purpose.

    Supply bytes, a bytearray or a memoryview. Encode text first. Give 1 to 64
    distinct public encryption keys in the policy's write suite. The iterable
    is consumed once. Supply signing_key exactly when the purpose requires it.

    now defaults to the clock in whole seconds since 1970. max_plaintext counts
    bytes (default 256 MiB, maximum 4 GiB). Zero permits only empty plaintext.
    On refusal check HybridFileError.kind.
    """
    if signing_key is not None:
        _expect("signing_key", signing_key, SigningKey)
    return envelope.seal(
        _data("plaintext", plaintext),
        _expect("policy", policy, Policy),
        _expect("purpose", purpose, str),
        _all("recipients", recipients, EncryptionKey, MAX_RECIPIENTS),
        signing_key,
        _moment(now),
        _limit(max_plaintext),
    )


def open(
    file: Data,
    *,
    policy: Policy,
    purpose: str,
    key: DecryptionKey,
    trusted_signers: Iterable[VerificationKey] = (),
    now: int | None = None,
    max_plaintext: int = DEFAULT_MAX_PLAINTEXT,
) -> OpenedFile:
    """Check a file completely and return its content with the verified fields.

    Supply the purpose your application expects. For a signed purpose, pass
    trusted_signers as a finite iterable of public verification keys. It is
    consumed once. Omit it for an unsigned purpose, where signer will be None.

    now defaults to the clock in whole seconds since 1970. max_plaintext counts
    bytes (default 256 MiB, maximum 4 GiB). Zero permits only empty plaintext.
    On refusal check HybridFileError.kind.
    """
    return envelope.open_file(
        _data("file", file),
        _expect("policy", policy, Policy),
        _expect("purpose", purpose, str),
        _expect("key", key, DecryptionKey),
        _all("trusted_signers", trusted_signers, VerificationKey),
        _moment(now),
        _limit(max_plaintext),
    )


def inspect(file: Data) -> UnverifiedHeader:
    """Check the structure of a file and read its header, without a key.

    All fields are unverified. Never take the expected purpose or the trusted
    signers for open() from this header.
    """
    return envelope.inspect_unverified(_data("file", file))


def _data(name: str, value: Data) -> Data:
    if not isinstance(value, Data):
        _bad(f"Give {name} as bytes, a bytearray or a memoryview.")
    return value


def _expect(name: str, value: _Item, kind: type[_Item]) -> _Item:
    if not isinstance(value, kind):
        _bad(f"Give {name} as {kind.__name__}.")
    return value


def _all(
    name: str, values: Iterable[_Item], kind: type[_Item], limit: int | None = None
) -> list[_Item]:
    message = f"Give {name} as an iterable of {kind.__name__} objects."
    if isinstance(values, str | Data) or not isinstance(values, Iterable):
        _bad(message)
    items: list[_Item] = []
    for item in values:
        if limit is not None and len(items) == limit:
            _bad(f"Give at most {limit} {name}.")
        if not isinstance(item, kind):
            _bad(message)
        items.append(item)
    return items


def _moment(now: int | None) -> int:
    moment = int(time.time()) if now is None else now
    if not is_number(moment) or moment > _LAST_SECOND:
        _bad("Give the time in whole seconds since 1970, not in milliseconds.")
    return moment


def _limit(limit: int) -> int:
    if type(limit) is not int or not 0 <= limit <= MAX_PLAINTEXT:
        _bad("Give max_plaintext as a whole number from 0 to 2^32.")
    return limit


def _bad(message: str) -> NoReturn:
    raise HybridFileError(ErrorKind.BAD_ARGUMENT, message)
