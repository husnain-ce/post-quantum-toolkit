# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The parser alone, with fields that a correct writer never makes."""

from dataclasses import replace

from hybrid_file_crypto import ErrorKind, suites
from hybrid_file_crypto import format as layout

from .support import KitTestCase

WIDTHS = {suite.number: suite.sizes for suite in suites.SUITES}


def header(entries: int = 1) -> layout.Header:
    return layout.Header(
        suite=1,
        policy_id=bytes(32),
        policy_version=1,
        time=1,
        purpose="archive",
        signer_id=None,
        entries=tuple(
            layout.Entry(bytes([index]) * 32, bytes(1120), bytes(48)) for index in range(entries)
        ),
    )


def file(fields: layout.Header, records: int = 28, signature: int = 0) -> bytes:
    return fields.encode() + bytes(32) + bytes(records) + bytes(signature)


class Structure(KitTestCase):
    def accept(self, data: bytes) -> layout.ParsedFile:
        return layout.parse(data, WIDTHS)

    def refuse(self, data: bytes) -> None:
        self.assert_kind(ErrorKind.BAD_FILE, lambda: layout.parse(data, WIDTHS))

    def test_header_survives(self) -> None:
        for count in (1, 64):
            fields = header(count)
            parsed = self.accept(file(fields))
            self.assertEqual(parsed.header, fields)
            self.assertEqual(parsed.header_bytes, fields.encode())

    def test_record_lengths(self) -> None:
        full = layout.RECORD
        for length, plaintext in (
            (28, 0),
            (29, 1),
            (full, 65536),
            (full + 29, 65537),
            (2 * full, 131072),
        ):
            with self.subTest(length=length):
                parsed = self.accept(file(header(), length))
                self.assertEqual(parsed.plaintext_length, plaintext)
        for length in (0, 1, 27, full + 1, full + 27, full + 28, 2 * full + 28):
            with self.subTest(length=length):
                self.refuse(file(header(), length))

    def test_record_flags(self) -> None:
        records = list(self.accept(file(header(), 2 * layout.RECORD + 40)).records())
        self.assertEqual([len(record) for _, record in records], [65564, 65564, 40])
        flags = [associated for associated, _ in records]
        self.assertEqual(flags, [bytes(9), bytes(7) + b"\1\0", bytes(7) + b"\2\1"])

    def test_most_records(self) -> None:
        # Checked on the length alone, because such a file would take 4 GiB.
        layout._check_records(65536 * layout.RECORD)
        self.assert_kind(
            ErrorKind.BAD_FILE, lambda: layout._check_records(65536 * layout.RECORD + 29)
        )

    def test_numbers(self) -> None:
        for field in ("policy_version", "time"):
            self.accept(file(replace(header(), **{field: 2**53 - 1})))
            for value in (0, 2**53, 2**64 - 1):
                self.refuse(file(replace(header(), **{field: value})))

    def test_purposes(self) -> None:
        for name in ("a", "0", "a.b_c-d", "a" * 63):
            self.accept(file(replace(header(), purpose=name)))
        for name in ("", "A", ".a", "-a", "a b", "a\n", "a" * 64, "a\0"):
            self.refuse(file(replace(header(), purpose=name)))
        self.refuse(file(header()).replace(b"archive", b"archiv\xe9"))

    def test_recipients(self) -> None:
        first, second = header(2).entries
        self.refuse(file(replace(header(), entries=())))
        self.refuse(file(replace(header(), entries=(second, first))))
        self.refuse(file(replace(header(), entries=(first, first))))
        self.refuse(file(header(65)))

    def test_signed_byte(self) -> None:
        signed = replace(header(), signer_id=bytes(32))
        self.assertEqual(self.accept(file(signed, 28, 3373)).signature, bytes(3373))
        # Too short for the signature that the header promises.
        self.refuse(file(signed, 28, 3372))
        self.refuse(file(signed, 28))
        # Shorter than the signature, but long enough for a slice that counts
        # from the end to find something.
        self.refuse(file(signed, 1700))
        # Everything else fits a signed file.
        data = bytearray(file(signed, 28, 3373))
        data[3 + 1 + 2 + 32 + 8 + 8 + 1 + len("archive")] = 2
        self.refuse(bytes(data))
