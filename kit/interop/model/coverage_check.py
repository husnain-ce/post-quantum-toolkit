# SPDX-License-Identifier: Apache-2.0 OR MIT
# Recover each label from the encoded arguments before comparing readers.
# Check expensive facts once per file, then O(1) per call. O(N + FL) space.
from typing import NamedTuple

import hybrid_file_crypto as hfc
from hybrid_file_crypto import format as layout
from hybrid_file_crypto import keys, suites

from facts import Facts
from prove import require


class Evidence(NamedTuple):
    header: layout.Header
    origin: str
    length: int
    signature: bool | None
    usable_id: bytes
    tag: bool | None
    records: str | None


def observe(c, data):
    try:
        parsed = layout.parse(data, {s.number: s.sizes for s in suites.SUITES})
    except hfc.HybridFileError as error:
        require(
            error.kind == "bad-file" and data == bytes(len(data)),
            "unexpected structure",
        )
        return None
    h = parsed.header
    origin = next(
        name for name, o in c.origins.items() if o.identity == h.policy_id.hex()
    )
    o = c.origins[origin]
    key = c.decrypt[o.recipient]
    other = c.decrypt[c.origins["B" if origin == "A" else "A"].recipient]
    entries = {e.recipient_id: e for e in h.entries}
    require(set(entries) == {key.id, other.id}, "recipients")
    entry = entries[key.id]
    broken = entries[other.id]
    try:
        keys.unwrap(other, broken.enc, broken.wrapped)
    except suites.CryptoFailure:
        pass
    else:
        raise AssertionError("second entry opened")
    require(
        (h.suite, h.purpose, h.policy_version, h.time)
        == (c.index + 1, o.name, o.version, o.time),
        "header",
    )
    signature = None
    if h.signer_id is not None:
        signer = c.verify[o.signer + "-pub"]
        require(h.signer_id == signer.id, "signer")
        signature = keys.verify(
            signer, suites.body_digest(parsed.body), parsed.signature
        )
    fields = (h, origin, parsed.plaintext_length, signature, key.id)
    file_key = keys.unwrap(key, entry.enc, entry.wrapped)
    derived = suites.by_number(h.suite).file_keys(file_key, parsed.header_bytes)
    if not suites.same_bytes(derived.tag, parsed.tag):
        return Evidence(*fields, False, None)

    cipher = suites.RecordCipher(derived.payload_key)
    pieces = [cipher.open(record, aad) for aad, record in parsed.records()]
    if all(piece is not None for piece in pieces):
        require(
            b"".join(pieces) == origin.encode() * parsed.plaintext_length, "payload"
        )
        source = origin
    elif pieces[0] is not None and pieces[1] is None:
        source = "damaged"
    else:
        # A rejected record set alone does not prove the swap was built.
        source = "B" if origin == "A" else "A"
        donor = c.files[source, True if h.signer_id else None, "good"]
        first = len(parsed.header_bytes) + len(parsed.tag)
        require(parsed.body[first:] == donor[first : len(parsed.body)], "wrong donor")
    return Evidence(*fields, True, source)


def decode(c, call, evidence, policies):
    p = policies[call.policy]
    rule = next((r for r in p.purposes if r.name == call.purpose), None)
    wants = rule.signed if rule else None
    wire = (
        len(c.data[call.file])
        <= call.limit + 28 * ((call.limit + 65535) // 65536) + 131072
    )
    e = evidence[call.file]
    if e is None:
        return Facts(wants, bool(call.trust), wire, False)
    h = e.header
    allowed = version = None
    if rule:
        allowed = c.suite in rule.read
        version = int(h.policy_version > p.version) - int(
            h.policy_version < rule.min_version
        )
    clock = int(h.time > call.now + 300) - int(h.time < call.now)
    signed = h.signer_id is not None
    signer = c.verify.get(call.trust)
    trusted = bool(signer and signer.suite == c.suite and signer.id == h.signer_id)
    key = c.decrypt[call.key]
    same_suite = key.suite == c.suite
    entry = any(key.id == a.recipient_id for a in h.entries) if same_suite else None
    unwrap = key.id == e.usable_id if entry else None
    return Facts(
        wants,
        bool(call.trust),
        wire,
        True,
        e.length <= call.limit,
        call.purpose == h.purpose,
        p.id == h.policy_id,
        allowed,
        version,
        clock,
        signed,
        trusted if signed else None,
        e.signature,
        e.origin,
        same_suite,
        entry,
        unwrap,
        e.tag if unwrap else None,
        e.records if unwrap else None,
    )


def cover(c, results):
    calls = [c.call(f) for f in results]
    require(len(set(calls)) == len(results), "distinct rows share an input")
    require({a.file for a in calls} == set(range(len(c.data))), "unused fixture")
    policies = [hfc.Policy.parse(text) for text in c.policies]
    evidence = [observe(c, data) for data in c.data]
    for expected, call in zip(results, calls, strict=True):
        actual = decode(c, call, evidence, policies)
        require(expected == actual, "cover", expected, actual)
    return calls
