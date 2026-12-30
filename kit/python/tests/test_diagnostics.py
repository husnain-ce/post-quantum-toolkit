# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check what a logger sees in the library's frames, apart from the caller's."""

import traceback
import unittest
from unittest.mock import patch

import hybrid_file_crypto as hfc
from hybrid_file_crypto import keys

from .support import SETTINGS, decryption_keys, signing_key


class Diagnostics(unittest.TestCase):
    def check_refusal(self, call, marker):
        try:
            call()
        except hfc.HybridFileError as error:
            self.assertFalse(marker in repr(error.args))
            self.assertTrue(error.__context__ is None, "kept the underlying exception")
            frames = traceback.StackSummary.extract(
                traceback.walk_tb(error.__traceback__), capture_locals=True
            )
            for frame in frames:
                if "hybrid_file_crypto" in frame.filename:
                    self.assertFalse(marker in repr(frame.locals), frame.name)
            return
        self.fail("the operation succeeded")

    def test_key_text(self):
        text = signing_key("pure-1024").secret_text()
        marker = text.split(".")[-1][:18]
        for parse in (hfc.DecryptionKey.parse, hfc.EncryptionKey.parse, hfc.parse_key):
            with self.subTest(name=parse.__qualname__):
                self.check_refusal(lambda parse=parse: parse(text + "!"), marker)

    def test_seed(self):
        seed = b"private test seed"
        self.check_refusal(lambda: hfc.DecryptionKey("pure-1024", seed), seed.decode())

    def test_key_supplied_as_policy(self):
        text = signing_key("pure-1024").secret_text()
        self.check_refusal(lambda: hfc.Policy.parse(text), text.split(".")[-1][:18])

    def test_seal_arguments(self):
        key = decryption_keys(SETTINGS[0].suite)[0]
        marker = "private test content"
        self.check_refusal(lambda: SETTINGS[0].seal(marker.encode(), [key, key]), marker)

    def test_wrap_failure(self):
        marker = "private test content"

        def refuse(key, file_key):
            raise ValueError(file_key)

        with patch.object(keys, "wrap", refuse):
            recipients = decryption_keys(SETTINGS[0].suite, 1)
            self.check_refusal(lambda: SETTINGS[0].seal(marker.encode(), recipients), marker)
