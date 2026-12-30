# SPDX-License-Identifier: Apache-2.0 OR MIT
# A row has exactly one value for each defined question. Enumerating N rows
# costs O(N) time and O(1) working space. None means the question has no object.
from itertools import product
from typing import NamedTuple


class Facts(NamedTuple):
    wants: bool | None  # Missing purpose, signed=no, signed=yes.
    named: bool
    wire_ok: bool
    structure: bool
    plain_ok: bool | None = None
    same_name: bool | None = None
    same_id: bool | None = None
    allowed: bool | None = None
    version: int | None = None  # Below the floor, in range, above the ceiling.
    clock: int | None = None  # Older, now through +300, later than +300.
    signed: bool | None = None
    trusted: bool | None = None  # Includes the signer's suite.
    signature: bool | None = None  # Under the actual signer, even if untrusted.
    header: str | None = None  # Two distinguishable file origins.
    key_suite: bool | None = None
    entry: bool | None = None
    unwrap: bool | None = None
    tag: bool | None = None
    records: str | None = None  # Origin of the record set, or "damaged".


BITS = (False, True)
BANDS = (-1, 0, 1)
ORIGINS = ("A", "B")
# A well formed file inside the plaintext limit always fits the wire budget (§9).
SIZES = ((True, True), (True, False), (False, False))


def policies():
    yield None, None, None
    yield from product(BITS, BITS, BANDS)


def signatures():
    for named in BITS:
        yield False, named, None, None
        for trusted, valid in product(BITS if named else (False,), BITS):
            yield True, named, trusted, valid


def recipients():
    # There is no tag decision without a file key, and no authenticated
    # header to compare a record set with until the tag has matched.
    yield False, None, None, None, None
    yield True, False, None, None, None
    yield True, True, False, None, None
    yield True, True, True, False, None
    for source in (*ORIGINS, "damaged"):
        yield True, True, True, True, source


def rows():
    # No parsed fields on a malformed input. Caller facts still apply.
    for wants, named, wire in product((None, *BITS), BITS, BITS):
        yield Facts(wants, named, wire, False)
    # Keep independent later faults even when an earlier one masks them.
    for size, origin, sig, key, policy, name, identity, clock in product(
        SIZES, ORIGINS, signatures(), recipients(), policies(), BITS, BITS, BANDS
    ):
        wire, plain = size
        signed, named, trusted, signature = sig
        wants, allowed, version = policy
        yield Facts(
            wants,
            named,
            wire,
            True,
            plain,
            name,
            identity,
            allowed,
            version,
            clock,
            signed,
            trusted,
            signature,
            origin,
            *key,
        )
