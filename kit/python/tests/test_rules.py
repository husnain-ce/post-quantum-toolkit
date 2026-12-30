# SPDX-License-Identifier: Apache-2.0 OR MIT
"""What a policy refuses, and what counts as a wrong argument."""

import hybrid_file_crypto as hfc
from hybrid_file_crypto import DecryptionKey, EncryptionKey, ErrorKind, Policy, Purpose, SigningKey

from .support import NOW, SUITES, KitTestCase, Setting, decryption_keys, policy, signing_key

SMALL = b"small file"
X25519 = "hybrid-x25519"


def one_purpose(
    version: int = 5,
    read: tuple[str, ...] = SUITES[:1],
    signed: bool = False,
    min_version: int = 1,
    policy_id: bytes = bytes(32),
) -> Policy:
    rules = Purpose("archive", read[0], read, signed, min_version)
    return Policy(policy_id, version, (rules, Purpose("payment", X25519, SUITES[:1], False)))


def write(rules: Policy, signer: SigningKey | None = None) -> bytes:
    return hfc.seal(
        SMALL,
        policy=rules,
        purpose="archive",
        recipients=[decryption_keys(X25519)[0].public],
        signing_key=signer,
        now=NOW,
    )


def read(
    file: bytes,
    rules: Policy,
    purpose: str = "archive",
    now: int = NOW,
    trusted: tuple[hfc.VerificationKey, ...] = (),
    key: DecryptionKey | None = None,
) -> bytes:
    return hfc.open(
        file,
        policy=rules,
        purpose=purpose,
        key=key or decryption_keys(X25519)[0],
        trusted_signers=trusted,
        now=now,
    ).plaintext


class Reading(KitTestCase):
    def test_policy_versions(self) -> None:
        rules = one_purpose(version=5, min_version=3)
        for version, allowed in ((2, False), (3, True), (5, True), (6, False)):
            file = write(one_purpose(version=version))
            with self.subTest(version=version):
                if allowed:
                    self.assertEqual(read(file, rules), SMALL)
                else:
                    self.assert_kind(ErrorKind.NOT_ALLOWED, lambda f=file: read(f, rules))

    def test_clock(self) -> None:
        rules = one_purpose()
        file = write(rules)
        self.assertEqual(read(file, rules, now=NOW - 300), SMALL)
        self.assert_kind(ErrorKind.NOT_ALLOWED, lambda: read(file, rules, now=NOW - 301))

    def test_purpose_policy_and_suite(self) -> None:
        file = write(one_purpose())
        for rules, purpose in (
            (one_purpose(), "payment"),
            (one_purpose(), "missing"),
            (one_purpose(), "archive\n"),
            (one_purpose(policy_id=b"\1" * 32), "archive"),
            (one_purpose(read=SUITES[1:]), "archive"),
        ):
            with self.subTest(purpose=purpose):
                self.assert_kind(ErrorKind.NOT_ALLOWED, lambda r=rules, p=purpose: read(file, r, p))

    def test_signed_byte_must_match_the_policy(self) -> None:
        signer = signing_key(X25519)
        signed, plain = one_purpose(signed=True), one_purpose(signed=False)
        trusted = (signer.public,)
        self.assertEqual(read(write(signed, signer), signed, trusted=trusted), SMALL)
        for file, rules, keys in (
            (write(signed, signer), plain, ()),
            (write(plain), signed, trusted),
        ):
            self.assert_kind(
                ErrorKind.NOT_ALLOWED, lambda f=file, r=rules, k=keys: read(f, r, trusted=k)
            )

    def test_signers_that_nothing_would_check(self) -> None:
        plain = one_purpose(signed=False)
        trusted = (signing_key(X25519).public,)
        # The file does not matter, not even one that is no file or is too long.
        for file in (write(plain), b"", bytes(400_000)):
            call = {"file": file, "policy": plain, "key": decryption_keys(X25519)[0]}
            call |= {"trusted_signers": trusted, "max_plaintext": 1000}
            self.assert_kind(
                ErrorKind.BAD_ARGUMENT, lambda c=call: hfc.open(purpose="archive", **c)
            )
            # A purpose that the policy lacks is not one that it leaves unsigned.
            with self.assertRaises(hfc.HybridFileError) as caught:
                hfc.open(purpose="missing", **call)
            self.assertNotEqual(caught.exception.kind, ErrorKind.BAD_ARGUMENT)
        self.assert_kind(
            ErrorKind.NOT_ALLOWED, lambda: read(write(plain), plain, "missing", trusted=trusted)
        )

    def test_signer_must_be_trusted(self) -> None:
        rules = one_purpose(signed=True)
        file = write(rules, signing_key(X25519))
        stranger = SigningKey.generate(X25519).public
        other_suite = signing_key("pure-1024").public
        for trusted in ((), (stranger,), (other_suite,)):
            self.assert_kind(ErrorKind.NOT_ALLOWED, lambda t=trusted: read(file, rules, trusted=t))

    def test_key_of_someone_else(self) -> None:
        rules = one_purpose()
        file = write(rules)
        for key in (DecryptionKey.generate(X25519), decryption_keys("pure-1024")[0]):
            self.assert_kind(ErrorKind.NO_KEY, lambda k=key: read(file, rules, key=k))

    def test_policy_comes_before_the_signature_and_the_key(self) -> None:
        rules = one_purpose(signed=True)
        file = bytearray(write(rules, signing_key(X25519)))
        file[-1] ^= 1
        other = one_purpose(signed=True, policy_id=b"\1" * 32)
        trusted = (signing_key(X25519).public,)
        stranger = DecryptionKey.generate(X25519)
        call = {"trusted": trusted, "key": stranger}
        self.assert_kind(ErrorKind.NOT_ALLOWED, lambda: read(bytes(file), other, **call))
        self.assert_kind(ErrorKind.FAILED, lambda: read(bytes(file), rules, **call))


class Writing(KitTestCase):
    def refuse(self, kind: ErrorKind, **changes: object) -> None:
        arguments: dict[str, object] = {
            "plaintext": SMALL,
            "policy": policy(),
            "purpose": f"{X25519}.plain",
            "recipients": [decryption_keys(X25519)[0].public],
            "now": NOW,
        }
        with self.subTest(changes=changes):
            self.assert_kind(kind, lambda: hfc.seal(**(arguments | changes)))

    def test_missing_purpose(self) -> None:
        self.refuse(ErrorKind.NOT_ALLOWED, purpose="missing")

    def test_recipients(self) -> None:
        key = decryption_keys(X25519)[0].public
        many = [key.public for key in decryption_keys(X25519, 64)]
        for recipients in (
            [],
            [key, key],
            [*many, key],
            [decryption_keys("pure-1024")[0].public],
            [decryption_keys(X25519)[0]],
            [key, None],
            key,
        ):
            self.refuse(ErrorKind.BAD_ARGUMENT, recipients=recipients)

    def test_signing_key(self) -> None:
        signed = f"{X25519}.signed"
        self.refuse(ErrorKind.BAD_ARGUMENT, purpose=signed)
        self.refuse(ErrorKind.BAD_ARGUMENT, signing_key=signing_key(X25519))
        self.refuse(ErrorKind.BAD_ARGUMENT, purpose=signed, signing_key=signing_key("pure-1024"))
        self.refuse(ErrorKind.BAD_ARGUMENT, purpose=signed, signing_key=signing_key(X25519).public)

    def test_types_and_ranges(self) -> None:
        for now in (0, -1, 2**53, True, 1.5):
            self.refuse(ErrorKind.BAD_ARGUMENT, now=now)
        for limit in (-1, 2**32 + 1, True, None):
            self.refuse(ErrorKind.BAD_ARGUMENT, max_plaintext=limit)
        for plaintext in ("text", 5, None, [1, 2]):
            self.refuse(ErrorKind.BAD_ARGUMENT, plaintext=plaintext)
        self.refuse(ErrorKind.BAD_ARGUMENT, policy=policy().to_text())
        self.refuse(ErrorKind.BAD_ARGUMENT, purpose=b"archive")

    def test_largest_time(self) -> None:
        file = hfc.seal(
            SMALL,
            policy=policy(),
            purpose=f"{X25519}.plain",
            recipients=[decryption_keys(X25519)[0].public],
            now=253402300799,
        )
        self.assertEqual(hfc.inspect(file).time, 253402300799)

    def test_key_with_an_all_zero_secret(self) -> None:
        # Zero is a number below the prime, so the key itself is well formed.
        good = decryption_keys(X25519)[0].public
        weak = EncryptionKey(X25519, good.key[:1184] + bytes(32))
        self.refuse(ErrorKind.FAILED, recipients=[weak])


class Inspecting(KitTestCase):
    def test_fields(self) -> None:
        for signed in (False, True):
            setting = Setting("hybrid-p384", signed)
            recipients = decryption_keys(setting.suite, 3)
            header = hfc.inspect(setting.seal(SMALL, recipients))
            self.assertIsInstance(header, hfc.UnverifiedHeader)
            self.assertEqual(header.time, NOW)
            self.assertEqual(header.policy_id, policy().id)
            self.assertEqual(header.policy_version, policy().version)
            self.assertEqual(header.recipient_ids, tuple(sorted(key.id for key in recipients)))
            self.assertEqual(header.signer_id, signing_key(setting.suite).id if signed else None)
            self.assertEqual((header.suite, header.purpose), (setting.suite, setting.purpose))

    def test_bad_file(self) -> None:
        for file in (b"", b"HFC", b"HFC\1", b"HFC\0\0\4", bytes(5000)):
            self.assert_kind(ErrorKind.BAD_FILE, lambda f=file: hfc.inspect(f))
