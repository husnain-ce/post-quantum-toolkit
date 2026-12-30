# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Keys as text, the checks on public keys, and what secret keys refuse to show."""

import base64
import copy
import hashlib
import io
import json
import logging
import pickle
import traceback

import hybrid_file_crypto as hfc
from hybrid_file_crypto import (
    DecryptionKey,
    EncryptionKey,
    ErrorKind,
    SigningKey,
    VerificationKey,
    keys,
)
from hybrid_file_crypto.suites import p384

from .support import SETTINGS, SUITES, KitTestCase, Setting, decryption_keys, signing_key

ML_KEM_KEY = {"hybrid-x25519": 1184, "hybrid-p384": 1568, "pure-1024": 1568}


def with_check(kind: str, suite: str, key: bytes) -> str:
    prefix = f"hfc0.{kind}.{suite}."
    check = hashlib.sha256(prefix.encode() + key).digest()[:4]
    return prefix + base64.urlsafe_b64encode(key + check).decode().rstrip("=")


class Text(KitTestCase):
    def test_round_trip(self) -> None:
        for suite in SUITES:
            for secret in (decryption_keys(suite)[0], signing_key(suite)):
                self.assertEqual(type(secret).parse(secret.secret_text()), secret)
                self.assertEqual(hfc.parse_key(secret.secret_text()).public, secret.public)
                self.assertEqual(hfc.parse_key(secret.public.to_text()), secret.public)

    def test_kinds_do_not_mix(self) -> None:
        secret = decryption_keys("pure-1024")[0]
        for parser in (EncryptionKey, VerificationKey, SigningKey):
            error = self.assert_kind(
                ErrorKind.BAD_KEY, lambda p=parser: p.parse(secret.secret_text())
            )
            self.assertNotIn(secret.secret_text(), str(error))
        self.assertNotEqual(decryption_keys("pure-1024")[0], signing_key("pure-1024"))

    def test_key_files(self) -> None:
        text = signing_key("pure-1024").secret_text()
        for good in (
            text,
            f"{text}\n",
            f"{text}\r\n",
            f"# my key\n\n{text}\n\r\n# end",
            f"# ключ\n{text}".encode(),
        ):
            self.assertEqual(SigningKey.parse(good), signing_key("pure-1024"))
        for bad in (
            "",
            "# only a comment",
            f"{text}\n{text}",
            f" {text}",
            f"{text} ",
            f"{text}\t\n",
            f"{text}\r",
            f"{text}\r\r\n",
            f"# a\rb\n{text}",
            f"{text}\n# end\r",
            f"# a\r\r\n{text}",
            f"\ufeff{text}",
            f"{text}=",
            f"{text}\n\ud800",
            text.encode() + b"\n#\xff",
            text.upper(),
            text.replace("hfc0", "hfc1"),
            None,
        ):
            with self.subTest(bad=repr(bad)[:40]):
                self.assert_kind(ErrorKind.BAD_KEY, lambda b=bad: hfc.parse_key(b))

    def test_unused_bits(self) -> None:
        # 64 bytes and the check make 68, which leaves unused bits in the last letter.
        text = decryption_keys("pure-1024")[0].secret_text()
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        changed = text[:-1] + alphabet[alphabet.index(text[-1]) | 1]
        self.assertNotEqual(changed, text)
        self.assert_kind(ErrorKind.BAD_KEY, lambda: hfc.parse_key(changed))

    def test_lengths(self) -> None:
        for suite in SUITES:
            seed = 64 if suite == "pure-1024" else 32
            for length in (0, seed - 1, seed + 1):
                text = with_check("secret-decryption", suite, bytes(length))
                self.assert_kind(ErrorKind.BAD_KEY, lambda t=text: hfc.parse_key(t))
            for key in (decryption_keys(suite)[0].public, signing_key(suite).public):
                for data in (key.key[:-1], key.key + b"\0"):
                    text = with_check(key.KIND, suite, data)
                    self.assert_kind(ErrorKind.BAD_KEY, lambda t=text: hfc.parse_key(t))

    def test_unknown_suite(self) -> None:
        self.assert_kind(
            ErrorKind.BAD_KEY,
            lambda: hfc.parse_key(with_check("secret-signing", "pure-768", bytes(32))),
        )
        for name in ("pure-768", None, []):
            self.assert_kind(ErrorKind.BAD_ARGUMENT, lambda n=name: SigningKey.generate(n))


class PublicChecks(KitTestCase):
    def test_ed25519_bytes_round_trip_without_a_point_check(self) -> None:
        suite = "hybrid-x25519"
        ml_dsa = signing_key(suite).public.key[:-32]
        raw = ml_dsa + b"\xff" * 32
        text = with_check("public-verification", suite, raw)
        self.assertEqual(VerificationKey.parse(text).key, raw)

    def refuse(self, suite: str, key: bytes) -> None:
        self.assert_kind(ErrorKind.BAD_KEY, lambda: EncryptionKey(suite, key))

    def test_ml_kem_coefficients(self) -> None:
        for suite in SUITES:
            key = decryption_keys(suite)[0].public.key
            for start in (0, ML_KEM_KEY[suite] - 32 - 3):
                # The first of the two 12-bit numbers in three bytes.
                for value, valid in ((3328, True), (3329, False), (4095, False)):
                    low = value & 0xFF
                    high = (key[start + 1] & 0xF0) | (value >> 8)
                    changed = key[:start] + bytes([low, high]) + key[start + 2 :]
                    with self.subTest(suite=suite, start=start, value=value):
                        if valid:
                            EncryptionKey(suite, changed)
                        else:
                            self.refuse(suite, changed)

    def test_x25519_range(self) -> None:
        key = decryption_keys("hybrid-x25519")[0].public.key[:1184]
        prime = 2**255 - 19
        EncryptionKey("hybrid-x25519", key + (prime - 1).to_bytes(32, "little"))
        for number in (prime, prime + 1, 2**255, 2**256 - 1):
            self.refuse("hybrid-x25519", key + number.to_bytes(32, "little"))

    def test_ed25519_key_that_is_no_point(self) -> None:
        # The curve is -x^2 + y^2 = 1 + d x^2 y^2. For y = 2 no x solves it.
        prime = 2**255 - 19
        d = -121665 * pow(121666, -1, prime)
        square = 3 * pow(4 * d + 1, -1, prime) % prime
        self.assertEqual(pow(square, (prime - 1) // 2, prime), prime - 1)

        signer = signing_key("hybrid-x25519")
        no_point = (2).to_bytes(32, "little")
        key = VerificationKey("hybrid-x25519", signer.public.key[:1952] + no_point)
        self.assertEqual(VerificationKey.parse(key.to_text()), key)
        # The ML-DSA half is right, so only the Ed25519 half can refuse.
        signature = keys.sign(signer, bytes(64))
        self.assertTrue(keys.verify(signer.public, bytes(64), signature))
        self.assertFalse(keys.verify(key, bytes(64), signature))

    def test_p384_points(self) -> None:
        exchange = decryption_keys("hybrid-p384")[0].public.key
        signing = signing_key("hybrid-p384").public.key
        point = exchange[1568:]
        for bad in (
            b"\x04" + bytes(96),
            b"\x02" + point[1:],
            b"\x06" + point[1:],
            point[:-1] + bytes([point[-1] ^ 1]),
            bytes(97),
        ):
            self.refuse("hybrid-p384", exchange[:1568] + bad)
            self.assert_kind(
                ErrorKind.BAD_KEY, lambda b=bad: VerificationKey("hybrid-p384", signing[:2592] + b)
            )

    def test_p384_private_range(self) -> None:
        for number, valid in ((0, False), (1, True), (p384.ORDER - 1, True), (p384.ORDER, False)):
            seed = bytes(32) + number.to_bytes(48, "big")
            if valid:
                SigningKey("hybrid-p384", seed)
            else:
                self.assert_kind(ErrorKind.BAD_KEY, lambda s=seed: SigningKey("hybrid-p384", s))


class Secrets(KitTestCase):
    """A seed must not leave through any of the usual side doors."""

    def shown(self, text: str, key: DecryptionKey | SigningKey) -> bool:
        seed = key._seed
        # Halves too, because a composite seed might be shown in part.
        forms = [key.secret_text().rsplit(".", 1)[1][:40]]
        for part in (seed[:16], seed[-16:]):
            forms += [part.hex(), repr(part)[2:-1], base64.b64encode(part).decode()[:20]]
        return any(form in text for form in forms)

    def all_keys(self) -> list[DecryptionKey | SigningKey]:
        return [key for s in SUITES for key in (decryption_keys(s)[0], signing_key(s))]

    def test_printing_and_logging(self) -> None:
        for key in self.all_keys():
            stream = io.StringIO()
            logger = logging.Logger("test")
            logger.addHandler(logging.StreamHandler(stream))
            logger.error("%s %r", key, [key])
            with self.assertRaises(AssertionError) as caught:
                self.assertEqual(key, None)
            text = f"{key} {key!r} {stream.getvalue()} {caught.exception}"
            self.assertFalse(self.shown(text, key))
            self.assertIn(key.id.hex(), text)
            # The helper does find a seed when there is one.
            self.assertTrue(self.shown(key._seed.hex(), key))
            self.assertTrue(self.shown(key.secret_text(), key))

    def test_serialising(self) -> None:
        for key in self.all_keys():
            for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
                with self.assertRaises(TypeError):
                    pickle.dumps(key, protocol)
            for call in (copy.copy, copy.deepcopy, json.dumps, vars):
                with self.assertRaises(TypeError):
                    call(key)
            with self.assertRaises(TypeError):
                key.__getstate__()

    def test_failed_open_in_a_detailed_traceback(self) -> None:
        for setting in SETTINGS:
            file = bytearray(setting.seal(b"content that stays private"))
            file[-1] ^= 1
            self.check_traceback(setting, bytes(file))

    def check_traceback(self, setting: Setting, file: bytes) -> None:
        key = decryption_keys(setting.suite)[0]
        try:
            setting.open(file)
        except hfc.HybridFileError as error:
            # Error reporters often send the local variables of every frame.
            detailed = traceback.TracebackException.from_exception(error, capture_locals=True)
            text = "".join(detailed.format())
        self.assertIn("plaintext", text)
        self.assertFalse(self.shown(text, key))
        self.assertNotIn("stays private", text)

    def test_opened_file(self) -> None:
        opened = SETTINGS[0].open(SETTINGS[0].seal(b"content that stays private"))
        self.assertNotIn("stays private", repr(opened))

    def test_errors_survive_pickling(self) -> None:
        error = self.assert_kind(ErrorKind.BAD_KEY, lambda: hfc.parse_key("nothing"))
        again = pickle.loads(pickle.dumps(error))  # noqa: S301
        self.assertEqual((again.kind, str(again)), (error.kind, str(error)))
