# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The same simultaneous mistakes in each public writer."""

import json
from pathlib import Path

import hybrid_file_crypto as hfc

from .support import KitTestCase, decryption_keys, signing_key


class SealErrors(KitTestCase):
    def test_order(self) -> None:
        path = Path(__file__).resolve().parents[2] / "vectors" / "seal-errors.json"
        cases = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(len(cases), 126)
        suite, other = "pure-1024", "hybrid-x25519"
        policies = [hfc.Policy.new(hfc.Purpose("p", suite, (suite,), s)) for s in (False, True)]
        many = [key.public for key in decryption_keys(suite, 65)]
        for first, second, kind in cases:
            faults = {first, second}
            keys = [] if "none" in faults else many.copy() if "many" in faults else many[:1]
            if "recipient-suite" in faults:
                keys[0] = decryption_keys(other)[0].public
            if "duplicate" in faults:
                keys.append(keys[0])
            if "bad-recipient" in faults:
                keys.append(None)
            signer = signing_key(other if "signer-suite" in faults else suite)
            with self.subTest(first=first, second=second):
                with self.assertRaises(hfc.HybridFileError) as error:
                    hfc.seal(
                        b"ab" if "size" in faults else b"a",
                        policy=None if "policy" in faults else policies["extra" not in faults],
                        purpose="unknown" if "purpose" in faults else "p",
                        now=0
                        if "time-low" in faults
                        else 253402300800
                        if "time-high" in faults
                        else 1,
                        max_plaintext=-1
                        if "limit-low" in faults
                        else 2**32 + 1
                        if "limit-high" in faults
                        else 1,
                        recipients=keys,
                        signing_key=False
                        if "bad-signer" in faults
                        else None
                        if "missing" in faults
                        else signer,
                    )
                self.assertEqual(error.exception.kind, kind)

    def test_unreadable_input_precedes_purpose(self) -> None:
        from .support import policy

        data = memoryview(b"a")
        data.release()
        with self.assertRaises(hfc.HybridFileError) as error:
            hfc.seal(
                data,
                policy=policy(),
                purpose="unknown",
                recipients=[decryption_keys("pure-1024")[0].public],
            )
        self.assertEqual(error.exception.kind, hfc.ErrorKind.BAD_ARGUMENT)
