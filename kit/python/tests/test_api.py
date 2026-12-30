# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Python arguments at the public boundary."""

from collections.abc import Iterator

import hybrid_file_crypto as hfc
from hybrid_file_crypto import ErrorKind

from .support import NOW, KitTestCase, Setting, decryption_keys, policy, signing_key


class Arguments(KitTestCase):
    def setUp(self) -> None:
        self.setting = Setting("hybrid-x25519", False)
        self.key = decryption_keys(self.setting.suite)[0]
        self.options = {"policy": policy(), "purpose": self.setting.purpose, "now": NOW}

    def test_refuse_milliseconds(self) -> None:
        file = self.setting.seal(b"x")
        options = self.options | {"now": NOW * 1000}
        for call in (
            lambda: hfc.seal(b"x", recipients=[self.key.public], **options),
            lambda: hfc.open(file, key=self.key, **options),
        ):
            self.assert_kind(ErrorKind.BAD_ARGUMENT, call)
        last = self.options | {"now": 253402300799}
        self.assertTrue(hfc.seal(b"x", recipients=[self.key.public], **last))

    def test_empty_text_is_not_a_collection_of_verification_keys(self) -> None:
        file = self.setting.seal(b"x")
        for value in ("", b"", bytearray(), memoryview(b"")):
            with self.subTest(value=value):
                self.assert_kind(
                    ErrorKind.BAD_ARGUMENT,
                    lambda v=value: hfc.open(file, key=self.key, trusted_signers=v, **self.options),
                )

    def test_one_pass_key_iterators(self) -> None:
        signer = signing_key(self.setting.suite)
        options = self.options | {"purpose": "hybrid-x25519.signed"}
        recipients = iter([self.key.public])
        trusted = iter([signer.public])

        def seal() -> bytes:
            return hfc.seal(b"x", recipients=recipients, signing_key=signer, **options)

        file = seal()

        def read() -> bytes:
            return hfc.open(file, key=self.key, trusted_signers=trusted, **options).plaintext

        self.assertEqual(read(), b"x")
        self.assert_kind(ErrorKind.BAD_ARGUMENT, seal)
        self.assert_kind(ErrorKind.NOT_ALLOWED, read)

    def test_stop_at_first_extra_recipient(self) -> None:
        def recipients() -> Iterator[hfc.EncryptionKey]:
            for _ in range(65):
                yield self.key.public
            self.fail("read beyond the first extra recipient")

        self.assert_kind(
            ErrorKind.BAD_ARGUMENT, lambda: hfc.seal(b"", recipients=recipients(), **self.options)
        )

    def test_released_view(self) -> None:
        view = memoryview(b"x")
        view.release()
        for call in (self.setting.seal, self.setting.open, hfc.inspect):
            with self.subTest(call=call):
                self.assert_kind(ErrorKind.BAD_ARGUMENT, lambda c=call: c(view))

    def test_limit_counts_bytes_in_a_view(self) -> None:
        value = memoryview(bytearray(8)).cast("I")
        self.assert_kind(
            ErrorKind.TOO_LARGE,
            lambda: hfc.seal(value, recipients=[self.key.public], max_plaintext=2, **self.options),
        )
        file = self.setting.seal(memoryview(b"a1b2")[::2])
        self.assertEqual(self.setting.open(file).plaintext, b"ab")

    def test_inspection_reads_only_the_header_and_lengths(self) -> None:
        file = bytearray(self.setting.seal(b"a" * (2 << 20)))
        expected = hfc.inspect(bytes(file))
        strided = memoryview(file[::-1])[::-1]
        with self.allocates_less_than(1 << 20):
            header = hfc.inspect(file)
            self.assertEqual(hfc.inspect(strided), expected)
            self.assertEqual(hfc.inspect(memoryview(file).cast("B", [1, len(file)])), expected)
        file.clear()
        self.assertEqual(header, expected)
        self.assertIsInstance(header.policy_id, bytes)
        self.assertIsInstance(header.recipient_ids[0], bytes)

    def test_refuse_oversized_buffers_before_copying(self) -> None:
        data = bytearray(2 << 20)
        bytes_policy, text_policy = bytes(data), "x" * len(data)
        options = self.options | {"max_plaintext": 0}
        for kind, call in (
            ("too-large", lambda: hfc.seal(data, recipients=[self.key.public], **options)),
            ("too-large", lambda: hfc.open(memoryview(data), key=self.key, **options)),
            ("bad-policy", lambda: hfc.Policy.parse(bytes_policy)),
            ("bad-policy", lambda: hfc.Policy.parse(text_policy)),
        ):
            with self.subTest(kind=kind), self.allocates_less_than(len(data)):
                self.assert_kind(kind, call)


class ZeroLimit(KitTestCase):
    def test_empty_only(self) -> None:
        setting = Setting("pure-1024", False)
        key = decryption_keys(setting.suite)[0]
        options = {"policy": policy(), "purpose": setting.purpose, "max_plaintext": 0}
        empty = hfc.seal(b"", recipients=[key.public], **options)
        self.assertEqual(hfc.open(empty, key=key, **options).plaintext, b"")
        self.assert_kind(
            ErrorKind.TOO_LARGE, lambda: hfc.seal(b"x", recipients=[key.public], **options)
        )
        file = setting.seal(b"x")
        self.assert_kind(ErrorKind.TOO_LARGE, lambda: hfc.open(file, key=key, **options))
