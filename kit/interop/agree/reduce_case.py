# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Keep a smaller witness only if its ruling and every wrong reader survive.
Try whole fields first, then chunks. Text deletion can take O(n²) trials, so
the caller also supplies a time budget. Space stays linear in one witness.
"""

import base64
import re
from dataclasses import replace
from time import monotonic

from cases import DEFAULT_LIMIT, STEP0
from files import ENC, SIGNATURE, TAG, TRUST
from texts import checked, valid_policy


def wrong_key_syntax(text):
    # Unknown but well-formed key material would need a cryptographic ruling.
    # Keep only deletions whose rejection follows from the text alone.
    text = text.replace("\r\n", "\n")
    lines = [s for s in text.split("\n") if s and not s.startswith("#")]
    if "\r" in text or len(lines) != 1:
        return True
    match = re.fullmatch(
        r"(hfc0\.(?:public-encryption|secret-decryption|public-verification|secret-signing)"
        r"\.(?:hybrid-x25519|hybrid-p384|pure-1024)\.)([a-zA-Z0-9_-]+)",
        lines[0],
    )
    if not match or len(match[2]) % 4 == 1:
        return True
    raw = base64.urlsafe_b64decode(match[2] + "==")
    return len(raw) <= 4 or checked(match[1], raw[:-4]) != lines[0]


def preserves_text(case, text):
    if case.request["op"] == "policy":
        return valid_policy(text) == (case.want == "ok")
    if case.want == "bad-key":
        return wrong_key_syntax(text)

    # Preserve the key itself, including the public half expected in the vector.
    def lines(s):
        return [
            line
            for line in s.replace("\r\n", "\n").split("\n")
            if line and not line.startswith("#")
        ]

    return "\r" not in text.replace("\r\n", "") and lines(text) == lines(case.request["text"])


def smaller_text(case, keep, deadline):
    text = case.request["text"]
    parts = 2
    while text and monotonic() < deadline:
        width = (len(text) + parts - 1) // parts
        for i in range(0, len(text), width):
            if monotonic() >= deadline:
                return case
            short = text[:i] + text[i + width :]
            if not preserves_text(case, short):
                continue
            candidate = replace(case, request=case.request | {"text": short})
            if keep(candidate):
                case, text = candidate, short
                parts = max(2, parts - 1)
                break
        else:
            if width == 1:
                break
            parts = min(len(text), parts * 2)
    return case


def compact_policy(r):
    # The reader consults one purpose. Keep a rule even for an unknown name,
    # since a policy with no purposes would be an entirely different error.
    lines = [s for s in r["policy"].split("\n") if s and not s.startswith("#")]
    selected = next((s for s in lines[3:] if s.split()[1] == r["purpose"]), lines[3])
    return "\n".join([*lines[:3], selected])


def file_lengths(case):
    r = case.request
    file = r["file"]
    if case.section == STEP0 or case.want == "bad-file":
        # Any bytes have the same ruling in step 0. Below 1319 bytes no suite
        # can fit even a one-letter purpose, one entry and an empty record.
        yield 0
        if case.want == "bad-file":
            yield from (1, 4, 6, 38, 46, 55, 1318)
            return
    if case.section == "§7 step 1, §9":
        yield r["limit"] + max(1, (r["limit"] + 65535) // 65536) * 28 + 131073
        return
    if len(file) < 1319 or case.want.startswith("ok"):
        return
    if case.want == "bad-argument" and case.section != STEP0:
        return
    # Only shorten a well-shaped record area. A signed no-key case must keep
    # the original bytes so that the signature still passes before step 5.
    s = int.from_bytes(file[4:6]) - 1
    if s not in range(3):
        return
    flag = 55 + file[54]
    signed = file[flag]
    if signed and case.want == "no-key":
        return
    count = flag + 1 + signed * 32
    n = int.from_bytes(file[count : count + 2])
    overhead = count + 2 + n * (80 + ENC[s]) + TAG[s] + signed * SIGNATURE[s]
    if case.want == "too-large" or case.section == STEP0:
        size = r["limit"] + 1
        yield overhead + size + 28 * ((size + 65535) // 65536)
    else:
        yield overhead + 28
        yield overhead + 29


def reduce_case(case, keep, deadline):
    if case.request["op"] != "open":
        return smaller_text(case, keep, deadline)

    def attempt(**changes):
        nonlocal case
        if monotonic() < deadline:
            candidate = replace(case, request=case.request | changes)
            if keep(candidate):
                case = candidate

    original = case.request
    policy = compact_policy(original)
    if len(policy) < len(original["policy"]) and valid_policy(policy):
        attempt(policy=policy)
    if case.section == STEP0 and 1 < original["limit"] < DEFAULT_LIMIT:
        attempt(limit=1)
    if case.section == TRUST and case.want == "not-allowed" and original["signers"]:
        attempt(signers=[])
    elif len(original["signers"]) > 1 and case.section == STEP0:
        attempt(signers=original["signers"][:1])
    for length in file_lengths(case):
        if length < len(case.request["file"]):
            attempt(file=case.request["file"][:length])
    return case
