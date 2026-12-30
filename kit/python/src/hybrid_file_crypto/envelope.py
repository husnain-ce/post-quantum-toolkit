# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The steps of writing and reading, in the order of SPEC sections 5 and 7.

Keep one private output buffer until every record passes. Time and space are
linear in the number of bytes, with at most 64 recipients to sort.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from io import BytesIO
from typing import NoReturn

from . import format as layout
from . import keys, suites
from .errors import ErrorKind, HybridFileError, failed
from .format import file_limit as file_limit
from .keys import DecryptionKey, EncryptionKey, SigningKey, VerificationKey
from .policy import Claim, Policy, Purpose

_WIDTHS = {suite.number: suite.sizes for suite in suites.SUITES}
Data = bytes | bytearray | memoryview


@dataclass(frozen=True, slots=True)
class UnverifiedHeader:
    """What a file says about itself. Anyone can write any of this."""

    suite: str
    policy_id: bytes
    policy_version: int
    time: int
    purpose: str
    signer_id: bytes | None
    recipient_ids: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class OpenedFile:
    """A file that passed every check, with the header fields it was made with."""

    plaintext: bytes = field(repr=False)
    suite: str
    policy_id: bytes
    policy_version: int
    time: int
    purpose: str
    signer: VerificationKey | None
    recipient_ids: tuple[bytes, ...]


def seal(
    plaintext: Data,
    policy: Policy,
    purpose: str,
    recipients: Sequence[EncryptionKey],
    signing_key: SigningKey | None,
    now: int,
    max_plaintext: int,
) -> bytes:
    if not recipients:
        _bad_argument("Give from 1 to 64 recipients.")
    with _view(plaintext) as view:
        rules = policy.purpose(purpose)
        _check_writer_keys(rules, recipients, signing_key)
        plaintext = _snapshot(plaintext, view, max_plaintext)
    suite = suites.by_name(rules.write)
    file_key = suites.random_bytes(32)
    header = layout.Header(
        suite=suite.number,
        policy_id=policy.id,
        policy_version=policy.version,
        time=now,
        purpose=purpose,
        signer_id=None if signing_key is None else signing_key.id,
        entries=_wrap_all(recipients, file_key),
    ).encode()
    file_keys = suite.file_keys(file_key, header)
    cipher = suites.RecordCipher(file_keys.payload_key)
    # Reserving the exact size avoids repeated large reallocations on macOS.
    body_size = len(header) + len(file_keys.tag) + layout.records_size(len(plaintext))
    signature_size = suite.sizes.signature if signing_key is not None else 0
    output = BytesIO(bytes(body_size + signature_size))
    output.write(header)
    output.write(file_keys.tag)
    for associated, piece in layout.pieces(plaintext):
        output.write(cipher.seal(piece, associated))
    if signing_key is not None:
        with output.getbuffer() as view:
            digest = suites.body_digest(view[:body_size])
        output.write(keys.sign(signing_key, digest))
    return output.getvalue()


def open_file(
    data: Data,
    policy: Policy,
    purpose: str,
    key: DecryptionKey,
    trusted: Sequence[VerificationKey],
    now: int,
    max_plaintext: int,
) -> OpenedFile:
    if trusted and policy.leaves_unsigned(purpose):
        _bad_argument("Name no trusted signers, because the policy leaves this purpose unsigned.")
    with _view(data) as view:
        parsed = layout.parse(_snapshot(data, view, layout.file_limit(max_plaintext)), _WIDTHS)
    if parsed.plaintext_length > max_plaintext:
        _too_large()
    header = parsed.header
    fields = _describe(header)
    claim = Claim(
        purpose=header.purpose,
        suite=fields.suite,
        policy_id=header.policy_id,
        policy_version=header.policy_version,
        time=header.time,
        signed=header.signer_id is not None,
    )
    policy.check(purpose, claim, now)
    signer = _find_signer(fields, trusted)
    if signer is not None:
        digest = suites.body_digest(parsed.body)
        if not keys.verify(signer, digest, parsed.signature):
            raise failed()
    entry = _find_entry(header, fields.suite, key)
    plaintext = _decrypt(parsed, entry, key)
    # Raised here and not where the check failed, so that tools which log the
    # local variables of a traceback do not see the file key.
    if plaintext is None:
        raise failed()
    return OpenedFile(
        plaintext=plaintext,
        suite=fields.suite,
        policy_id=fields.policy_id,
        policy_version=fields.policy_version,
        time=fields.time,
        purpose=fields.purpose,
        signer=signer,
        recipient_ids=fields.recipient_ids,
    )


def inspect_unverified(data: Data) -> UnverifiedHeader:
    with _view(data) as view:
        return _describe(layout.inspect(view, _WIDTHS))


def _view(data: Data) -> memoryview:
    try:
        return memoryview(data)
    except ValueError:
        _bad_argument("Use a memoryview that has not been released.")


def _snapshot(data: Data, view: memoryview, limit: int) -> bytes:
    # The caller pins the buffer. len(view) may count rows instead of bytes.
    if view.nbytes > limit:
        _too_large()
    return data if type(data) is bytes else view.tobytes()


def _check_writer_keys(
    rules: Purpose, recipients: Sequence[EncryptionKey], signing_key: SigningKey | None
) -> None:
    if len({key.id for key in recipients}) != len(recipients):
        _bad_argument("Give each recipient once.")
    if any(key.suite != rules.write for key in recipients):
        _bad_argument(f"Use {rules.write} keys for all recipients of this purpose.")
    if rules.signed and signing_key is None:
        _bad_argument("Give a signing key, because the policy wants this purpose signed.")
    if not rules.signed and signing_key is not None:
        _bad_argument("Leave out the signing key, because this purpose is not signed.")
    if signing_key is not None and signing_key.suite != rules.write:
        _bad_argument(f"Use a {rules.write} signing key for this purpose.")


def _wrap_all(recipients: Sequence[EncryptionKey], file_key: bytes) -> tuple[layout.Entry, ...]:
    entries = []
    for key in sorted(recipients, key=lambda key: key.id):
        try:
            enc, wrapped = keys.wrap(key, file_key)
        except ValueError:
            # Such a key passes the checks on its form, but anyone knows its secret.
            raise HybridFileError(
                ErrorKind.FAILED,
                "One recipient's key cannot be used safely. Ask its owner for another.",
            ) from None
        entries.append(layout.Entry(key.id, enc, wrapped))
    return tuple(entries)


def _describe(header: layout.Header) -> UnverifiedHeader:
    return UnverifiedHeader(
        suite=suites.by_number(header.suite).name,
        policy_id=header.policy_id,
        policy_version=header.policy_version,
        time=header.time,
        purpose=header.purpose,
        signer_id=header.signer_id,
        recipient_ids=tuple(entry.recipient_id for entry in header.entries),
    )


def _find_signer(
    header: UnverifiedHeader, trusted: Sequence[VerificationKey]
) -> VerificationKey | None:
    if header.signer_id is None:
        return None
    for key in trusted:
        if key.suite == header.suite and key.id == header.signer_id:
            return key
    raise HybridFileError(
        ErrorKind.NOT_ALLOWED,
        "The file was signed by someone you did not list. Add their key only if you trust it.",
    )


def _find_entry(header: layout.Header, suite: str, key: DecryptionKey) -> layout.Entry:
    if key.suite == suite:
        for entry in header.entries:
            if entry.recipient_id == key.id:
                return entry
    raise HybridFileError(
        ErrorKind.NO_KEY, "The file was not made for this key. Use the key it was made for."
    )


def _decrypt(parsed: layout.ParsedFile, entry: layout.Entry, key: DecryptionKey) -> bytes | None:
    """Return the plaintext, or None if any check fails."""
    try:
        file_key = keys.unwrap(key, entry.enc, entry.wrapped)
    except suites.CryptoFailure:
        return None
    file_keys = suites.by_name(key.suite).file_keys(file_key, parsed.header_bytes)
    if not suites.same_bytes(file_keys.tag, parsed.tag):
        return None
    cipher = suites.RecordCipher(file_keys.payload_key)
    plaintext = BytesIO(bytes(parsed.plaintext_length))
    for associated, record in parsed.records():
        piece = cipher.open(record, associated)
        if piece is None:
            return None
        plaintext.write(piece)
    return plaintext.getvalue()


def _too_large() -> NoReturn:
    raise HybridFileError(
        ErrorKind.TOO_LARGE, "The data is over the size limit. Raise max_plaintext or split it."
    )


def _bad_argument(message: str) -> NoReturn:
    raise HybridFileError(ErrorKind.BAD_ARGUMENT, message)
