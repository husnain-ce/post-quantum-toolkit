# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Where each field of a file sits, and the limits on it (SPEC section 5).

Nothing here touches a key. Input is hostile until the reader has finished, so
every length is checked before it is used.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from itertools import pairwise
from typing import Final, NoReturn, Protocol

from .common import ID_LENGTH, MAX_NUMBER, MAX_PIECES, MAX_RECIPIENTS, PIECE, is_purpose_name
from .errors import ErrorKind, HybridFileError

MAGIC: Final = b"HFC"
VERSION: Final = 0
RECORD_OVERHEAD: Final = 28
RECORD: Final = PIECE + RECORD_OVERHEAD
WRAPPED: Final = 48

# Room for the largest header, 64 recipients in suite 2, and its signature.
_HEADER_ALLOWANCE: Final = 131072


class Widths(Protocol):
    """The three lengths that depend on the suite."""

    @property
    def enc(self) -> int: ...
    @property
    def tag(self) -> int: ...
    @property
    def signature(self) -> int: ...


@dataclass(frozen=True, slots=True)
class Entry:
    """One recipient's copy of the file key, still encrypted."""

    recipient_id: bytes
    enc: bytes
    wrapped: bytes


@dataclass(frozen=True, slots=True)
class Header:
    suite: int
    policy_id: bytes
    policy_version: int
    time: int
    purpose: str
    signer_id: bytes | None
    entries: tuple[Entry, ...]

    def encode(self) -> bytes:
        purpose = self.purpose.encode("ascii")
        parts = [
            MAGIC,
            _u8(VERSION),
            _u16(self.suite),
            self.policy_id,
            _u64(self.policy_version),
            _u64(self.time),
            _u8(len(purpose)),
            purpose,
            _u8(0 if self.signer_id is None else 1),
            self.signer_id or b"",
            _u16(len(self.entries)),
        ]
        for entry in self.entries:
            parts += (entry.recipient_id, entry.enc, entry.wrapped)
        return b"".join(parts)


@dataclass(frozen=True, slots=True)
class ParsedFile:
    """A file with a sound structure. Nothing in it has been verified."""

    header: Header
    header_bytes: bytes
    tag: bytes
    signature: bytes
    body: memoryview
    _records: memoryview

    @property
    def plaintext_length(self) -> int:
        return _plaintext_length(len(self._records))

    def records(self) -> Iterator[tuple[bytes, memoryview]]:
        """Each record with its associated data, in order."""
        return _cut(self._records, RECORD)


def pieces(plaintext: bytes) -> Iterator[tuple[bytes, memoryview]]:
    """Each piece of the plaintext with its associated data, in order."""
    return _cut(memoryview(plaintext), PIECE)


def records_size(length: int) -> int:
    return length + RECORD_OVERHEAD * _pieces_in(length, PIECE)


def file_limit(max_plaintext: int) -> int:
    """The longest file worth looking at for a limit on the plaintext."""
    return records_size(max_plaintext) + _HEADER_ALLOWANCE


def parse(data: bytes, widths: Mapping[int, Widths]) -> ParsedFile:
    """Read the structure of a file, or raise bad-file."""
    reader = _Reader(data)
    header, tag, body_end = _structure(reader, len(data), widths)
    header_end = reader.position - len(tag)
    view = memoryview(data)
    records = view[reader.position : body_end]
    return ParsedFile(header, data[:header_end], tag, data[body_end:], view[:body_end], records)


def inspect(data: memoryview, widths: Mapping[int, Widths]) -> Header:
    """Only the header and the total byte count matter, so copy no more than that."""
    if not data.nbytes:
        _damaged()
    if data.c_contiguous:
        with data.cast("B") as raw:
            prefix = raw[:_HEADER_ALLOWANCE].tobytes()
    else:
        # A strided view can only be sliced along its first dimension.
        row_size = data.nbytes // len(data)
        prefix = data[: _pieces_in(_HEADER_ALLOWANCE, row_size)].tobytes()
    reader = _Reader(prefix)
    return _structure(reader, data.nbytes, widths)[0]


def _structure(
    reader: "_Reader", size: int, widths: Mapping[int, Widths]
) -> tuple[Header, bytes, int]:
    if reader.take(len(MAGIC)) != MAGIC:
        _bad("This is not a hybrid-file-crypto file. Check that you chose the right one.")
    if reader.number(1) != VERSION:
        _bad("The file has another format version. Open it with a library that reads that version.")
    suite = reader.number(2)
    width = widths.get(suite)
    if width is None:
        _bad("The file names a suite that does not exist. Ask the sender for a fresh copy.")
    header = _header(reader, suite, width)
    tag = reader.take(width.tag)

    signature_length = 0 if header.signer_id is None else width.signature
    body_end = size - signature_length
    # Slices do not complain about a negative length, so compare first.
    if body_end < reader.position:
        _damaged()
    _check_records(body_end - reader.position)
    return header, tag, body_end


def _plaintext_length(length: int) -> int:
    return length - RECORD_OVERHEAD * _pieces_in(length, RECORD)


def _header(reader: "_Reader", suite: int, width: Widths) -> Header:
    policy_id = reader.take(ID_LENGTH)
    policy_version = reader.counted_number()
    time = reader.counted_number()
    purpose = reader.purpose()
    signed = reader.number(1)
    if signed > 1:
        _damaged()
    signer_id = reader.take(ID_LENGTH) if signed else None
    count = reader.number(2)
    if not 1 <= count <= MAX_RECIPIENTS:
        _damaged()
    entries = tuple(
        Entry(reader.take(ID_LENGTH), reader.take(width.enc), reader.take(WRAPPED))
        for _ in range(count)
    )
    ids = [entry.recipient_id for entry in entries]
    if any(first >= second for first, second in pairwise(ids)):
        _damaged()
    return Header(suite, policy_id, policy_version, time, purpose, signer_id, entries)


def _check_records(length: int) -> None:
    full, rest = divmod(length, RECORD)
    if rest:
        # A last record without content is the sign of an empty file only.
        if rest < RECORD_OVERHEAD or (rest == RECORD_OVERHEAD and full):
            _damaged()
    elif not full:
        _damaged()
    if _pieces_in(length, RECORD) > MAX_PIECES:
        _damaged()


def _pieces_in(length: int, size: int) -> int:
    return max(1, (length + size - 1) // size)


def _cut(data: memoryview, size: int) -> Iterator[tuple[bytes, memoryview]]:
    count = _pieces_in(len(data), size)
    for index in range(count):
        associated = _u64(index) + _u8(1 if index == count - 1 else 0)
        yield associated, data[index * size : (index + 1) * size]


class _Reader:
    """Takes fields from the front of a file and stops at its end."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.position = 0

    def take(self, length: int) -> bytes:
        end = self.position + length
        if end > len(self._data):
            _damaged()
        field = self._data[self.position : end]
        self.position = end
        return field

    def number(self, length: int) -> int:
        return int.from_bytes(self.take(length), "big")

    def counted_number(self) -> int:
        value = self.number(8)
        if not 1 <= value <= MAX_NUMBER:
            _damaged()
        return value

    def purpose(self) -> str:
        # Latin-1 maps every byte to one character, so the name check sees all.
        name = self.take(self.number(1)).decode("latin-1")
        if not is_purpose_name(name):
            _damaged()
        return name


def _u8(value: int) -> bytes:
    return value.to_bytes(1, "big")


def _u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def _u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def _damaged() -> NoReturn:
    _bad("The file is cut short or damaged. Ask the sender for a fresh copy.")


def _bad(message: str) -> NoReturn:
    raise HybridFileError(ErrorKind.BAD_FILE, message)
