#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Answers the questions of check.py with the modules of the Python library."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "python/src"))

from cryptography.exceptions import InvalidSignature, InvalidTag  # noqa: E402
from cryptography.hazmat.primitives import hashes, hpke  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mlkem, x25519  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

from hybrid_file_crypto.suites import p384  # noqa: E402
from hybrid_file_crypto.suites.hybrid_p384 import HYBRID_P384  # noqa: E402
from hybrid_file_crypto.suites.signatures import ML_DSA_65, ML_DSA_87  # noqa: E402

KEM = {
    "768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
    "1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
}
DSA = {"65": ML_DSA_65, "87": ML_DSA_87}
HASH = {"256": hashes.SHA256, "384": hashes.SHA384}


class Refused(Exception):
    pass


class NotAsked(Exception):
    """The package offers no way to put this question."""


def need(holds):
    if not holds:
        raise Refused
    return b""


def answer(q):
    op = q.pop("op")
    kind = q.pop("set", None)
    size = q.pop("size", None)
    b = {name: bytes.fromhex(text) for name, text in q.items()}
    if op == "mlkem-public":
        return KEM[kind][0].from_seed_bytes(b["seed"]).public_key().public_bytes_raw()
    if op == "mlkem-check":
        KEM[kind][1].from_public_bytes(b["public"])
        return b""
    if op == "mlkem-open":
        return KEM[kind][0].from_seed_bytes(b["seed"]).decapsulate(b["ciphertext"])
    if op == "hpke-open":
        # The one-call HPKE of this package has no associated data. The format has none either.
        if b["associated"]:
            raise NotAsked
        suite = hpke.Suite(hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
        key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(b["seed"])
        return suite.decrypt(b["enc"] + b["ciphertext"], key, b["info"])
    if op == "mldsa-public":
        return DSA[kind].public_bytes(b["seed"])
    if op == "mldsa-verify":
        return need(DSA[kind].verify(b["public"], b["message"], b["context"], b["signature"]))
    if op == "ed25519-verify":
        ed25519.Ed25519PublicKey.from_public_bytes(b["public"]).verify(b["signature"], b["message"])
        return b""
    if op == "p384-verify":
        need(len(b["signature"]) == 96)
        return need(HYBRID_P384.signature.classical.verify(b["public"], b["message"], b["signature"]))
    if op == "p384-agree":
        return p384.private_key(b["key"]).exchange(ec.ECDH(), p384.public_key(b["public"]))
    if op == "x25519-agree":
        key = x25519.X25519PrivateKey.from_private_bytes(b["key"])
        return key.exchange(x25519.X25519PublicKey.from_public_bytes(b["public"]))
    if op == "hkdf":
        return HKDF(HASH[kind](), size, b["salt"], b["info"]).derive(b["key"])
    if op == "gcm-open":
        return AESGCM(b["key"]).decrypt(b["nonce"], b["ciphertext"], b["associated"])
    raise SystemExit(f"unknown question {op}")


for line in sys.stdin:
    try:
        print("ok", answer(json.loads(line)).hex())
    except (Refused, ValueError, InvalidSignature, InvalidTag):
        print("refused")
    except NotAsked:
        print("not asked")
