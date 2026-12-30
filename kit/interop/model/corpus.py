# SPDX-License-Identifier: Apache-2.0 OR MIT
# Each ciphertext serves a whole class of calls. For N rows and F files of
# length L, building the cover costs O(N + FL) time and space.
import base64
import hashlib
import json
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

import hybrid_file_crypto as hfc
from hybrid_file_crypto import keys, suites

from facts import BITS
from prove import require

KIT = Path(__file__).resolve().parents[2]
NAMES = ("hybrid-x25519", "hybrid-p384", "pure-1024")
WIDTHS = ((1120, 32, 3373), (1665, 48, 4723), (1568, 48, 4627))
# One over the wire budget for limit 1, exactly on it for limit 2.
LENGTH = 131102


class Origin(NamedTuple):
    name: str
    identity: str
    version: int
    time: int
    recipient: str
    signer: str


class Call(NamedTuple):
    file: int
    policy: int
    purpose: str
    key: str
    trust: str
    now: int
    limit: int


def policy(name, identity, version, minimum, write, read, signed):
    flag = "yes" if signed else "no"
    return (
        f"hfc0 policy\nid {identity}\nversion {version}\n"
        f"purpose {name} write={write} read={read} signed={flag} min-version={minimum}"
    )


def fault(f):
    if f.tag is False:
        return "tag"
    if f.records == "damaged":
        return "last"
    if f.records and f.records != f.header:
        return "swap"
    return "good"


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i + 1 :]


class Corpus:
    def __init__(self, index, texts):
        self.index = index
        self.suite = NAMES[index]
        self.other = NAMES[(index + 1) % 3]
        self.foreign = f"s{(index + 1) % 3 + 1}-alice"
        prefix = f"s{index + 1}-"
        self.absent = prefix + "carol"
        self.enc, self.tag, self.sig = WIDTHS[index]
        self.origins = {
            "A": Origin("a", "aa" * 32, 2, 1001, prefix + "alice", prefix + "signer"),
            "B": Origin(
                "b", "bb" * 32, 3, 2002, prefix + "bob", prefix + "other-signer"
            ),
        }
        self.texts = texts
        self.decrypt = {
            name: hfc.DecryptionKey.parse(texts[name])
            for name in [
                self.absent,
                self.foreign,
                *(o.recipient for o in self.origins.values()),
            ]
        }
        self.sign = {
            k.signer: hfc.SigningKey.parse(texts[k.signer])
            for k in self.origins.values()
        }
        self.verify = {
            k + "-pub": hfc.VerificationKey.parse(texts[k + "-pub"]) for k in self.sign
        }
        self.files = {None: bytes(LENGTH)}
        self.expected = {}
        self.policies = {}
        for signed in BITS:
            self.build(signed)
        self.indices = {label: i for i, label in enumerate(self.files)}
        require(len(set(self.files.values())) == len(self.files) == 25, "file count")
        self.data = list(self.files.values())

    def plain_length(self, signed):
        # Two record overheads, a one-letter purpose and two recipients.
        overhead = 59 + 2 * (80 + self.enc) + self.tag + 56 + signed * (32 + self.sig)
        return LENGTH - overhead

    def seal(self, name, plain, rule, signer):
        # Like vectorgen's broken second entry, change one wrap BEFORE the
        # writer authenticates the header. Opening never uses this hook.
        o = self.origins[name]
        selected = self.decrypt[o.recipient]
        wrap = keys.wrap

        def second_entry(key, file_key):
            enc, wrapped = wrap(key, file_key)
            if key.id == selected.id:
                return enc, wrapped
            if name == "A":
                return enc, flip(wrapped, 0)
            return bytes(len(enc)), bytes(len(wrapped))

        recipients = [self.decrypt[k.recipient].public for k in self.origins.values()]
        with patch.object(keys, "wrap", second_entry):
            file = hfc.seal(
                plain,
                policy=hfc.Policy.parse(rule),
                purpose=o.name,
                recipients=recipients,
                signing_key=signer,
                now=o.time,
            )
        return file, ",".join(sorted(key.id.hex() for key in recipients))

    def build(self, signed):
        n = self.plain_length(signed)
        require(65536 < n <= 131072, "need two records")
        body_end = LENGTH - signed * self.sig
        records = body_end - n - 56
        tag = records - self.tag
        bases = {}
        for name, o in self.origins.items():
            rule = policy(
                o.name, o.identity, o.version, 1, self.suite, self.suite, signed
            )
            plain = name.encode() * n
            signer = self.sign[o.signer] if signed else None
            file, recipients = self.seal(name, plain, rule, signer)
            require(len(file) == LENGTH, "wrong fixture length")
            bases[name] = file[:body_end]
            signer_id = signer.id.hex() if signer else "-"
            self.expected[name, signed] = (
                f"ok {n} {hashlib.sha256(plain).hexdigest()} {self.suite} {o.identity} "
                f"{o.version} {o.time} {o.name} {signer_id} {recipients}"
            )
        for name, body in bases.items():
            other = bases["B" if name == "A" else "A"]
            changes = {
                "good": body,
                "tag": flip(body, tag),
                "last": flip(body, body_end - 1),
                "swap": body[:records] + other[records:],
            }
            for reason, changed in changes.items():
                if signed:
                    # Sign AFTER edits, so a later fault can stand alone.
                    signer = self.sign[self.origins[name].signer]
                    signature = keys.sign(
                        signer, suites.body_digest(memoryview(changed))
                    )
                    self.files[name, True, reason] = changed + signature
                    self.files[name, False, reason] = changed + flip(signature, 0)
                else:
                    self.files[name, None, reason] = changed

    def call(self, f):
        o = self.origins[f.header or "A"]
        purpose = o.name if f.same_name is not False else "x"
        identity = o.identity if f.same_id is not False else "cc" * 32
        version = o.version
        floor, ceiling = {
            -1: (version + 1, version + 1),
            0: (version, version),
            1: (1, version - 1),
            None: (1, version),
        }[f.version]
        write = self.other if f.allowed is False or o.name == "b" else self.suite
        read = write
        if f.allowed and write == self.other:
            read = ",".join(s for s in NAMES if s in (write, self.suite))
        rule = policy(
            "z" if f.wants is None else purpose,
            identity,
            ceiling,
            floor,
            write,
            read,
            f.wants,
        )
        number = self.policies.setdefault(rule, len(self.policies))
        other = self.origins["B" if o.name == "a" else "A"]
        key = o.recipient
        if f.key_suite is False:
            key = self.foreign
        elif f.entry is False:
            key = self.absent
        elif f.unwrap is False:
            key = other.recipient
        trust = ""
        if f.named:
            trust = (o if f.trusted else other).signer + "-pub"
        now = o.time - {-1: -1000, 0: 300, 1: 301, None: 0}[f.clock]
        limit = 2 if f.wire_ok else 1
        if f.structure:
            label = (f.header, f.signature, fault(f))
            if f.wire_ok:
                limit = self.plain_length(f.signed) - int(not f.plain_ok)
        else:
            label = None
        return Call(self.indices[label], number, purpose, key, trust, now, limit)

    def batch(self, calls):
        return json.dumps(
            dict(
                files=[base64.b64encode(data).decode() for data in self.data],
                policies=list(self.policies),
                decrypt={k: self.texts[k] for k in self.decrypt},
                verify={k: self.texts[k] for k in self.verify},
                calls=[c._asdict() for c in calls],
            ),
            separators=(",", ":"),
        ).encode()
