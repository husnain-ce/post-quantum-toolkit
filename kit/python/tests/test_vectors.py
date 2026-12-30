# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Every case of the shared test vectors. A missing file is an error, not a skip."""

import base64
import hashlib
import json
import os
import unittest
from pathlib import Path
from typing import Any

import hybrid_file_crypto as hfc
from hybrid_file_crypto import suites
from hybrid_file_crypto.common import LABEL
from hybrid_file_crypto.suites.symmetric import hkdf

from .support import KitTestCase

_IN_REPOSITORY = Path(__file__).resolve().parents[2] / "vectors" / "vectors.json"
PATH = Path(os.environ.get("HFC_VECTORS", _IN_REPOSITORY))
PARSERS = (hfc.EncryptionKey, hfc.DecryptionKey, hfc.VerificationKey, hfc.SigningKey)


class Vectors(KitTestCase):
    data: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.data = json.loads(PATH.read_text(encoding="utf-8"))

    def test_format(self) -> None:
        self.assertEqual(self.data["format"], "hybrid-file-crypto/v0 vectors")
        for name in ("key_cases", "policy_cases", "derive_cases", "open_cases"):
            self.assertTrue(self.data[name], name)

    def test_keys(self) -> None:
        for case in self.data["key_cases"]:
            with self.subTest(case["id"]):
                if case["valid"]:
                    self.check_valid_key(case)
                    continue
                self.assert_kind("bad-key", lambda c=case: hfc.parse_key(c["text"]))
                for parser in PARSERS:
                    self.assert_kind("bad-key", lambda c=case, p=parser: p.parse(c["text"]))

    def check_valid_key(self, case: dict[str, Any]) -> None:
        key = hfc.parse_key(case["text"])
        self.assertEqual(
            (key.KIND, key.suite, key.id.hex()), (case["kind"], case["suite"], case["key_id"])
        )
        if isinstance(key, hfc.DecryptionKey | hfc.SigningKey):
            self.assertEqual(key.public.to_text(), case["public"].strip())
            text = key.secret_text()
        else:
            text = key.to_text()
        self.assertIn(text, case["text"])

    def test_policies(self) -> None:
        for case in self.data["policy_cases"]:
            with self.subTest(case["id"]):
                if case["valid"]:
                    policy = hfc.Policy.parse(case["text"])
                    self.assertEqual(hfc.Policy.parse(policy.to_text()), policy)
                else:
                    self.assert_kind("bad-policy", lambda c=case: hfc.Policy.parse(c["text"]))

    def test_derivations(self) -> None:
        for number, case in enumerate(self.data["derive_cases"]):
            with self.subTest(number=number, kind=case["kind"], suite=case["suite"]):
                suite = suites.by_name(case["suite"])
                {
                    "file-keys": self.check_file_keys,
                    "unwrap": self.check_unwrap,
                    "signed-message": self.check_message,
                }[case["kind"]](suite, case)

    def check_file_keys(self, suite: suites.Suite, case: dict[str, Any]) -> None:
        file_key, header = bytes.fromhex(case["file_key"]), bytes.fromhex(case["header"])
        derived = suite.file_keys(file_key, header)
        self.assertEqual(hkdf(suite.hash, file_key, LABEL + b" header").hex(), case["header_key"])
        self.assertEqual(derived.tag.hex(), case["tag"])
        self.assertEqual(derived.payload_key.hex(), case["payload_key"])

    def check_unwrap(self, suite: suites.Suite, case: dict[str, Any]) -> None:
        key = hfc.DecryptionKey.parse(self.data["keys"][case["key"]])
        file_key = suite.unwrap(
            key._seed, key.id, bytes.fromhex(case["enc"]), bytes.fromhex(case["wrapped"])
        )
        self.assertEqual(file_key.hex(), case["file_key"])

    def check_message(self, suite: suites.Suite, case: dict[str, Any]) -> None:
        message = suite.signature.message(bytes.fromhex(case["body_sha512"]))
        self.assertEqual(message.hex(), case["message"])

    def test_open(self) -> None:
        for case in self.data["open_cases"]:
            with self.subTest(case["id"]):
                try:
                    plaintext = self.open_case(case)
                except hfc.HybridFileError as error:
                    self.assertEqual(str(error.kind), case["result"])
                else:
                    self.assertEqual("ok", case["result"])
                    self.assertEqual(len(plaintext), case["plaintext_length"])
                    digest = hashlib.sha256(plaintext).hexdigest()
                    self.assertEqual(digest, case["plaintext_sha256"])

    def open_case(self, case: dict[str, Any]) -> bytes:
        keys, policies = self.data["keys"], self.data["policies"]
        return hfc.open(
            base64.b64decode(case["file"], validate=True),
            policy=hfc.Policy.parse(policies[case["policy"]]),
            purpose=case["purpose"],
            key=hfc.DecryptionKey.parse(keys[case["key"]]),
            trusted_signers=[hfc.VerificationKey.parse(keys[name]) for name in case["signers"]],
            now=case["now"],
            max_plaintext=case.get("max_plaintext", hfc.DEFAULT_MAX_PLAINTEXT),
        ).plaintext


if __name__ == "__main__":
    unittest.main()
