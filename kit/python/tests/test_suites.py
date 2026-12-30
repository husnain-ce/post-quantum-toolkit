# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Suite choices, vendor interoperability and the first-use checks."""

import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

import hybrid_file_crypto as hfc
from hybrid_file_crypto import SelfTestError, suites
from hybrid_file_crypto.suites import signatures
from hybrid_file_crypto.suites.symmetric import Hash, hkdf

from .support import SETTINGS, KitTestCase, Setting, decryption_keys, signing_key


class Published(KitTestCase):
    def test_hkdf_with_an_empty_salt(self) -> None:
        # RFC 5869, appendix A.3. The first 32 of its 42 bytes, which HKDF gives
        # unchanged when it is asked for fewer.
        self.assertEqual(
            hkdf(Hash.SHA256, b"\x0b" * 22, b"").hex(),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
        )

    def test_vendor_opens_writer_output(self) -> None:
        file_key = bytes(range(32))
        for name, number, kem, kdf in (
            ("hybrid-x25519", 1, hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256),
            ("hybrid-p384", 2, hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384),
            ("pure-1024", 3, hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA384),
        ):
            with self.subTest(suite=name):
                key = decryption_keys(name)[0]
                suite = suites.by_name(name)
                enc, wrapped = suite.wrap(key.public.key, key.id, file_key)
                info = b"hybrid-file-crypto/v0 recipient" + number.to_bytes(2, "big") + key.id
                vendor = hpke.Suite(kem, kdf, hpke.AEAD.AES_256_GCM)
                private = suite.exchange.private(key._seed)
                self.assertEqual(vendor.decrypt(enc + wrapped, private, info), file_key)

    def test_sizes(self) -> None:
        for suite in suites.SUITES:
            key, signer = decryption_keys(suite.name)[0], signing_key(suite.name)
            enc, wrapped = suite.wrap(key.public.key, key.id, bytes(32))
            self.assertEqual((len(enc), len(wrapped)), (suite.sizes.enc, 48))
            self.assertEqual(len(key.public.key), suite.sizes.encryption_key)
            self.assertEqual(len(signer.public.key), suite.sizes.verification_key)
            self.assertEqual(len(suite.signature.sign(signer._seed, b"D")), suite.sizes.signature)
            self.assertEqual(len(suite.file_keys(bytes(32), b"").tag), suite.sizes.tag)


class Encapsulations(KitTestCase):
    def check(self, suite: str, enc: bytes, valid: bool) -> None:
        key = decryption_keys(suite)[0]
        chosen = suites.by_name(suite)
        # Check the encoding separately. An unrelated tag failure could mask a missing check.
        with mock.patch.object(type(chosen.hpke), "open", return_value=bytes(32)) as decrypt:
            if valid:
                self.assertEqual(chosen.unwrap(key._seed, key.id, enc, bytes(48)), bytes(32))
                decrypt.assert_called_once()
            else:
                with self.assertRaises(suites.CryptoFailure):
                    chosen.unwrap(key._seed, key.id, enc, bytes(48))
                decrypt.assert_not_called()

    def test_x25519(self) -> None:
        key = decryption_keys("hybrid-x25519")[0]
        enc, _ = suites.by_name("hybrid-x25519").wrap(key.public.key, key.id, bytes(32))
        prime, share = 2**255 - 19, int.from_bytes(enc[1088:], "little")
        for number, valid in (
            (share, True),
            (9, True),
            (share | 2**255, False),
            (9 | 2**255, False),
            (prime + 9, False),
        ):
            with self.subTest(number=number):
                self.check("hybrid-x25519", enc[:1088] + number.to_bytes(32, "little"), valid)

    def test_p384(self) -> None:
        key = decryption_keys("hybrid-p384")[0]
        enc, _ = suites.by_name("hybrid-p384").wrap(key.public.key, key.id, bytes(32))
        self.check("hybrid-p384", enc, True)
        share = enc[1568:]
        # The hybrid form of X9.62 has the length of an uncompressed point.
        for bad in (bytes([6 + share[-1] % 2]) + share[1:], share[:-1], b"\x04" + bytes(96)):
            self.check("hybrid-p384", enc[:1568] + bad, False)


class Signatures(KitTestCase):
    def test_composite_seeds_draw_each_half_separately(self) -> None:
        for name, width in (("hybrid-x25519", 32), ("hybrid-p384", 48)):
            first, second = b"a" * 32, b"b" * width
            with mock.patch("os.urandom", side_effect=[first, second]) as draw:
                seed = suites.by_name(name).signature.new_seed()
            self.assertEqual(draw.call_args_list, [mock.call(32), mock.call(width)])
            self.assertEqual(seed, first + second)

    def test_both_halves_are_needed(self) -> None:
        for name, cut in (("hybrid-x25519", 3309), ("hybrid-p384", 4627)):
            scheme = suites.by_name(name).signature
            key = signing_key(name)
            good, other = (scheme.sign(key._seed, digest) for digest in (b"one", b"two"))
            self.assertTrue(scheme.verify(key.public.key, b"one", good))
            for mixed in (good[:cut] + other[cut:], other[:cut] + good[cut:]):
                self.assertFalse(scheme.verify(key.public.key, b"one", mixed))

    def test_ecdsa_always_has_the_smaller_half(self) -> None:
        half = suites.by_name("hybrid-p384").signature.classical
        order = ec.SECP384R1().group_order
        seed = half.new_seed()
        for _ in range(40):
            signature = half.sign(seed, b"message")
            self.assertLessEqual(int.from_bytes(signature[48:], "big"), (order - 1) // 2)
            self.assertTrue(half.verify(half.public_bytes(seed), b"message", signature))

    def test_ecdsa_numbers_out_of_range(self) -> None:
        half = suites.by_name("hybrid-p384").signature.classical
        order = ec.SECP384R1().group_order
        key = half.public_bytes(half.new_seed())
        for r, s in ((0, 1), (1, 0), (order, 1), (1, order), (0, 0)):
            signature = r.to_bytes(48, "big") + s.to_bytes(48, "big")
            self.assertFalse(half.verify(key, b"message", signature))


class SeedsThatDoNotFit(KitTestCase):
    def test_a_generator_draws_again(self) -> None:
        # No real seed is known to give a bad number, so the expansion is replaced.
        bad, good = bytes(32), b"g" * 32

        class Expansion:
            def __init__(self, seed: bytes) -> None:
                self.seed = seed

            def digest(self, length: int) -> bytes:
                return bytes(length) if self.seed == bad else b"\1" * length

        exchange = suites.by_name("hybrid-p384").exchange
        module = "hybrid_file_crypto.suites.hybrid_p384"
        with (
            mock.patch(f"{module}.hashlib.shake_256", Expansion),
            mock.patch(f"{module}.random_bytes", side_effect=[bad, good]),
        ):
            self.assertEqual(exchange.new_seed(), good)
            self.assert_kind("bad-key", lambda: hfc.DecryptionKey("hybrid-p384", bad))


class SelfTest(KitTestCase):
    def setUp(self) -> None:
        signatures.self_test.cache_clear()
        self.addCleanup(signatures.self_test.cache_clear)

    def test_contexts_hold_here(self) -> None:
        self.assertTrue(signatures.self_test())

    def test_a_library_that_ignores_contexts_is_noticed(self) -> None:
        class Careless:
            def __init__(self, key: mldsa.MLDSA65PublicKey) -> None:
                self.key = key

            @classmethod
            def from_public_bytes(cls, data: bytes) -> "Careless":
                return cls(mldsa.MLDSA65PublicKey.from_public_bytes(data))

            def verify(self, signature: bytes, data: bytes, context: bytes) -> None:
                self.key.verify(signature, data, b"one")

        class Broken:
            @classmethod
            def from_public_bytes(cls, data: bytes) -> "Broken":
                return cls()

            def verify(self, signature: bytes, data: bytes, context: bytes) -> None:
                raise InvalidSignature

        for public_type in (Careless, Broken):
            ml_dsa = signatures.MlDsa(mldsa.MLDSA65PrivateKey, public_type, 1952)
            self.assertFalse(ml_dsa.separates_contexts())

    def test_signing_and_verifying_stop(self) -> None:
        signed = [setting for setting in SETTINGS if setting.signed]
        files = [setting.seal(b"content") for setting in signed]
        plain = Setting("pure-1024", False)
        with mock.patch.object(signatures, "self_test", return_value=False):
            for setting, file in zip(signed, files, strict=True):
                with self.assertRaises(SelfTestError):
                    setting.seal(b"content")
                with self.assertRaises(SelfTestError):
                    setting.open(file)
            self.assertEqual(plain.open(plain.seal(b"content")).plaintext, b"content")

    def test_it_runs_once(self) -> None:
        setting = Setting("pure-1024", True)
        check = signatures.MlDsa.separates_contexts
        with mock.patch.object(
            signatures.MlDsa, "separates_contexts", autospec=True, side_effect=check
        ) as counted:
            for _ in range(3):
                setting.open(setting.seal(b"content"))
        self.assertEqual(counted.call_count, 2)

    def test_it_holds_when_threads_start_together(self) -> None:
        setting = Setting("hybrid-x25519", True)
        # Makes the shared keys and policy before the threads ask for them.
        setting.open(setting.seal(b"content"))
        signatures.self_test.cache_clear()
        gate = threading.Barrier(8)

        def run(_: int) -> bytes:
            gate.wait()
            return setting.open(setting.seal(b"content")).plaintext

        with (
            mock.patch.object(
                signatures.MlDsa,
                "separates_contexts",
                autospec=True,
                side_effect=signatures.MlDsa.separates_contexts,
            ) as counted,
            ThreadPoolExecutor(8) as pool,
        ):
            self.assertEqual(set(pool.map(run, range(8))), {b"content"})
        self.assertEqual(counted.call_count, 2)
