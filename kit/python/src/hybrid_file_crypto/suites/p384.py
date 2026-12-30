# SPDX-License-Identifier: Apache-2.0 OR MIT
"""P-384 keys as bytes. Suite 2 uses them for key exchange and for signatures."""

import os
from typing import Final

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CURVE: Final = ec.SECP384R1()
ORDER: Final = CURVE.group_order
NUMBER: Final = 48
POINT: Final = 97


def is_private_number(raw: bytes) -> bool:
    return 1 <= int.from_bytes(raw, "big") < ORDER


def private_key(raw: bytes) -> ec.EllipticCurvePrivateKey:
    if not is_private_number(raw):
        raise ValueError("private number out of range")
    return ec.derive_private_key(int.from_bytes(raw, "big"), CURVE)


def new_number() -> bytes:
    """Draw a private number. Drawing again keeps every value equally likely."""
    while True:
        raw = os.urandom(NUMBER)
        if is_private_number(raw):
            return raw


def public_key(point: bytes) -> ec.EllipticCurvePublicKey:
    # The vendor's library also takes compressed points, and the format does not.
    if len(point) != POINT or point[0] != 4:
        raise ValueError("not an uncompressed point")
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, point)


def point_bytes(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
