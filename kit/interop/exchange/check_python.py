# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the selected Python and its linked provider before starting a test run."""

import sys
from pathlib import Path

NEED = "Use Python 3.11 or later and cryptography 49 or later with HPKE, ML-KEM and ML-DSA."


def main():
    if sys.version_info < (3, 11):
        sys.exit(NEED)
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python/src"))
    try:
        import hybrid_file_crypto as hfc
    except ImportError as error:
        if (error.name or "").split(".")[0] not in ("cryptography", "_cffi_backend"):
            raise
        sys.exit(NEED)

    # Importing the key classes can succeed even if the provider lacks
    # an operation. Exercise the public API with disposable keys in memory.
    try:
        for suite in ("hybrid-x25519", "hybrid-p384", "pure-1024"):
            key = hfc.DecryptionKey.generate(suite)
            signer = hfc.SigningKey.generate(suite)
            policy = hfc.Policy.new(hfc.Purpose("check", suite, (suite,), signed=True))
            file = hfc.seal(
                b"",
                policy=policy,
                purpose="check",
                recipients=[key.public],
                signing_key=signer,
            )
            hfc.open(
                file,
                policy=policy,
                purpose="check",
                key=key,
                trusted_signers=[signer.public],
            )
    except (hfc.UnsupportedAlgorithm, hfc.SelfTestError):
        sys.exit(NEED)


if __name__ == "__main__":
    main()
