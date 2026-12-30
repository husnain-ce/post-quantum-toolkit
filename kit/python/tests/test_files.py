# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Writing and reading: round trips, damage and limits."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import hybrid_file_crypto as hfc
from hybrid_file_crypto import ErrorKind, suites
from hybrid_file_crypto import format as layout
from hybrid_file_crypto.suites import p384

from .support import NOW, SETTINGS, KitTestCase, Setting, decryption_keys, policy, signing_key

SMALL = b"small file"


class RoundTrip(KitTestCase):
    def test_lengths_and_recipients(self) -> None:
        content = bytes(range(256)) * 782
        for setting in SETTINGS:
            for count in (1, 2, 64):
                recipients = decryption_keys(setting.suite, count)
                for length in (0, 1, 65535, 65536, 65537, 200000):
                    with self.subTest(setting=setting, count=count, length=length):
                        file = setting.seal(content[:length], recipients)
                        for key in {recipients[0], recipients[-1]}:
                            self.assertEqual(setting.open(file, key).plaintext, content[:length])

    def test_verified_fields(self) -> None:
        for setting in SETTINGS:
            opened = setting.open(setting.seal(SMALL))
            signer = signing_key(setting.suite).public if setting.signed else None
            self.assertEqual(opened.signer, signer)
            self.assertEqual(opened.suite, setting.suite)
            self.assertEqual(opened.purpose, setting.purpose)
            self.assertEqual((opened.time, opened.policy_version), (NOW, 1))
            self.assertEqual(opened.policy_id, policy().id)
            self.assertEqual(opened.recipient_ids, (decryption_keys(setting.suite)[0].id,))

    def test_buffers_are_taken_as_input(self) -> None:
        setting = SETTINGS[0]
        file = setting.seal(bytearray(SMALL))
        self.assertEqual(setting.open(memoryview(file)).plaintext, SMALL)

    def test_clock_is_the_default_time(self) -> None:
        key = decryption_keys("pure-1024")[0]
        with patch("hybrid_file_crypto.api.time.time", side_effect=[NOW + 0.9, NOW, NOW - 301]):
            file = hfc.seal(
                SMALL, policy=policy(), purpose="pure-1024.plain", recipients=[key.public]
            )
            self.assertEqual(hfc.inspect(file).time, NOW)
            opened = hfc.open(file, policy=policy(), purpose="pure-1024.plain", key=key)
            self.assertEqual(opened.plaintext, SMALL)
            self.assert_kind(
                ErrorKind.NOT_ALLOWED,
                lambda: hfc.open(file, policy=policy(), purpose="pure-1024.plain", key=key),
            )


class Damage(KitTestCase):
    def test_every_changed_byte_is_refused(self) -> None:
        for setting in SETTINGS:
            file = bytearray(setting.seal(SMALL))
            for position in range(len(file)):
                file[position] ^= 1
                with (
                    self.subTest(setting=setting, position=position),
                    self.assertRaises(hfc.HybridFileError),
                ):
                    setting.open(file)
                file[position] ^= 1
            self.assertEqual(setting.open(file).plaintext, SMALL)

    def test_every_truncation_is_refused(self) -> None:
        for setting in SETTINGS:
            file = setting.seal(SMALL)
            for length in range(len(file)):
                with (
                    self.subTest(setting=setting, length=length),
                    self.assertRaises(hfc.HybridFileError),
                ):
                    setting.open(file[:length])

    def test_added_bytes_are_refused(self) -> None:
        for setting in SETTINGS:
            file = setting.seal(SMALL) + b"\0"
            self.assert_kind(ErrorKind.FAILED, lambda s=setting, f=file: s.open(f))

    def test_records_cannot_move(self) -> None:
        setting = Setting("hybrid-x25519", False)
        file = setting.seal(bytes(3 * layout.PIECE))
        start = len(file) - 3 * layout.RECORD
        records = [file[start + i * layout.RECORD :][: layout.RECORD] for i in range(3)]
        for order in ((1, 0, 2), (0, 1), (0, 2), (0, 1, 1)):
            moved = file[:start] + b"".join(records[index] for index in order)
            self.assert_kind(ErrorKind.FAILED, lambda moved=moved: setting.open(moved))

    def test_records_cannot_join_another_header(self) -> None:
        setting = Setting("pure-1024", False)
        first, second = setting.seal(SMALL), setting.seal(SMALL)
        cut = len(first) - layout.RECORD_OVERHEAD - len(SMALL)
        self.assert_kind(ErrorKind.FAILED, lambda: setting.open(first[:cut] + second[cut:]))

    def test_larger_ecdsa_half_is_refused(self) -> None:
        setting = Setting("hybrid-p384", True)
        file = setting.seal(SMALL)
        other = p384.ORDER - int.from_bytes(file[-48:], "big")
        twin = file[:-48] + other.to_bytes(48, "big")
        self.assert_kind(ErrorKind.FAILED, lambda: setting.open(twin))

    def test_failures_look_alike(self) -> None:
        signed, plain = Setting("hybrid-x25519", True), Setting("hybrid-x25519", False)
        enc = plain.first_enc
        messages = set()
        # The signature, then the encapsulation, the file key, the tag and a record.
        for setting, position in (
            (signed, -1),
            (plain, enc),
            (plain, enc + 1120),
            (plain, enc + 1120 + 48),
            (plain, -1),
        ):
            damaged = bytearray(setting.seal(SMALL))
            damaged[position] ^= 1
            error = self.assert_kind(ErrorKind.FAILED, lambda s=setting, d=damaged: s.open(d))
            self.assertIsNone(error.__context__)
            messages.add(str(error))
        self.assertEqual(len(messages), 1)

    def test_bad_points_in_enc_are_a_failure(self) -> None:
        # The structure is sound, so this is not bad-file.
        for suite, start, point in (
            ("hybrid-x25519", 1088, bytes(32)),
            ("hybrid-p384", 1568, b"\x04" + b"\x01" * 96),
        ):
            setting = Setting(suite, False)
            file = bytearray(setting.seal(SMALL))
            begin = setting.first_enc + start
            file[begin : begin + len(point)] = point
            self.assert_kind(ErrorKind.FAILED, lambda s=setting, f=file: s.open(f))


class Freshness(KitTestCase):
    def test_shared_policy_and_keys(self) -> None:
        gate = threading.Barrier(4, timeout=30)
        rules = policy()

        def round_trip(index: int) -> None:
            gate.wait()
            for setting in SETTINGS:
                key = decryption_keys(setting.suite)[0]
                plain = bytes([index]) * (65536 + index)
                file = setting.seal(plain, [key])
                opened = setting.open(file, key)
                self.assertEqual(opened.plaintext, plain)
                self.assertEqual(opened.policy_id, rules.id)
                signer = signing_key(setting.suite).public if setting.signed else None
                self.assertEqual(opened.signer, signer)

        # Populate the caches before the workers ask for the same objects.
        for setting in SETTINGS:
            decryption_keys(setting.suite)
            signing_key(setting.suite)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(round_trip, range(16)))

    def test_threads_share_no_nonce_and_no_key(self) -> None:
        setting = Setting("hybrid-x25519", False)
        key = decryption_keys(setting.suite)[0]
        with ThreadPoolExecutor(16) as pool:
            files = list(pool.map(lambda _: setting.seal(bytes(100_000)), range(64)))
        suite = suites.by_name(setting.suite)
        nonces, file_keys = set(), set()
        for file in files:
            parsed = layout.parse(file, {suite.number: suite.sizes})
            nonces.update(bytes(record[:12]) for _, record in parsed.records())
            entry = parsed.header.entries[0]
            file_keys.add(suite.unwrap(key._seed, key.id, entry.enc, entry.wrapped))
        self.assertEqual((len(nonces), len(file_keys)), (128, 64))


class Limits(KitTestCase):
    def test_one_output_buffer(self) -> None:
        setting = Setting("hybrid-x25519", True)
        content = b"x" * (8 << 20)
        # Allow spare capacity and record buffers, but not a second whole result.
        with self.allocates_less_than(12 << 20):
            file = setting.seal(content)
        with self.allocates_less_than(12 << 20):
            opened = setting.open(file)
        self.assertEqual(opened.plaintext, content)

    def open_limited(self, file: bytes, limit: int) -> bytes:
        return hfc.open(
            file,
            policy=policy(),
            purpose="hybrid-x25519.plain",
            key=decryption_keys("hybrid-x25519")[0],
            now=NOW,
            max_plaintext=limit,
        ).plaintext

    def test_reader_limit(self) -> None:
        file = Setting("hybrid-x25519", False).seal(bytes(100))
        self.assertEqual(self.open_limited(file, 100), bytes(100))
        self.assert_kind(ErrorKind.TOO_LARGE, lambda: self.open_limited(file, 99))
        # Longer than any file may be, so the content does not matter.
        self.assert_kind(ErrorKind.TOO_LARGE, lambda: self.open_limited(bytes(200_000), 0))
        # Within the limit for files, so the structure is judged first.
        self.assert_kind(ErrorKind.BAD_FILE, lambda: self.open_limited(bytes(1000), 0))

    def test_file_limit_formula(self) -> None:
        for limit, pieces in ((0, 1), (1, 1), (65536, 1), (65537, 2), (2**28, 4096)):
            self.assertEqual(layout.file_limit(limit), limit + 28 * pieces + 131072)

    def test_writer_limit(self) -> None:
        def write(length: int) -> bytes:
            return hfc.seal(
                bytes(length),
                policy=policy(),
                purpose="hybrid-x25519.plain",
                recipients=[decryption_keys("hybrid-x25519")[0].public],
                max_plaintext=10,
            )

        self.assertTrue(write(10))
        self.assert_kind(ErrorKind.TOO_LARGE, lambda: write(11))

    def test_work_grows_with_size(self) -> None:
        setting = Setting("hybrid-x25519", True)
        elapsed = []
        for mebibytes in (8, 64):
            content = bytes(mebibytes << 20)
            start = time.process_time()
            opened = setting.open(setting.seal(content))
            elapsed.append(time.process_time() - start)
            self.assertEqual(len(opened.plaintext), len(content))
        # Eight times the work. Quadratic code would take 64 times as long.
        self.assertLess(elapsed[1], 30 * elapsed[0])
