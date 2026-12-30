# SPDX-License-Identifier: Apache-2.0 OR MIT
"""A case carries its own ruling before any reader sees it. Only the public
fixture names cross into open vectors. Conversion is linear in the input.
"""

import base64
import hashlib
from dataclasses import dataclass

SUITES = ("hybrid-x25519", "hybrid-p384", "pure-1024")
MAX_NUMBER = (1 << 53) - 1
MAX_NOW = 253402300799  # the clock, not the time inside a file
DEFAULT_LIMIT = 256 << 20
STEP0 = "§7 step 0"
STEP6 = "§7 step 6, §3.2(3)"


def success(data):
    return f"ok {len(data)} {hashlib.sha256(data).hexdigest()}"


@dataclass(frozen=True)
class Case:
    name: str
    section: str
    want: str
    request: dict

    def vector(self):
        r = self.request
        item = {"id": self.name}
        if r["op"] == "open":
            name = self.name + "-policy"
            item.update(
                file=base64.b64encode(r["file"]).decode("ascii"),
                policy=name,
                purpose=r["purpose"],
                key=r["key"],
                signers=r["signers"],
                now=r["now"],
                result=self.want.split()[0],
            )
            if r["limit"] != DEFAULT_LIMIT:
                item["max_plaintext"] = r["limit"]
            if item["result"] == "ok":
                _, length, digest = self.want.split()
                item.update(plaintext_length=int(length), plaintext_sha256=digest)
            return {"policies": {name: r["policy"]}, "open_cases": [item]}

        item.update(text=r["text"], valid=self.want.startswith("ok"))
        if r["op"] == "key" and item["valid"]:
            _, kind, suite, key_id = self.want.split()
            item.update(kind=kind, suite=suite, key_id=key_id)
            if r["public"]:
                item["public"] = r["public"]
        return {r["op"] + "_cases": [item]}


def from_vector(section, fragment):
    if "open_cases" in fragment:
        v = fragment["open_cases"][0]
        want = v["result"]
        if want == "ok":
            want += f" {v['plaintext_length']} {v['plaintext_sha256']}"
        request = dict(
            op="open",
            file=base64.b64decode(v["file"], validate=True),
            policy=fragment["policies"][v["policy"]],
            purpose=v["purpose"],
            key=v["key"],
            signers=v["signers"],
            now=v["now"],
            limit=v.get("max_plaintext", DEFAULT_LIMIT),
        )
    elif "key_cases" in fragment:
        v = fragment["key_cases"][0]
        want = f"ok {v['kind']} {v['suite']} {v['key_id']}" if v["valid"] else "bad-key"
        request = dict(op="key", text=v["text"], public=v.get("public", ""))
    else:
        v = fragment["policy_cases"][0]
        want = "ok" if v["valid"] else "bad-policy"
        request = dict(op="policy", text=v["text"])
    return Case(v["id"], section, want, request)


def regressions(vectors):
    # Changing enc alone also invalidates the header tag. The supplied examples
    # let us test the reader's rule independently of that incidental failure.
    for v in vectors["open_cases"]:
        name = v["id"]
        if name.endswith("-signers-under-signed-no") or name == "s1-order-signers-before-limit":
            section, expected = STEP0, "bad-argument"
        elif name in ("s1-enc-x25519-9-plus-p", "s1-enc-x25519-high-bit"):
            section, expected = STEP6, "failed"
        elif name.endswith("-entry-of-another-recipient-broken"):
            section, expected = "§7 step 6 (other recipient)", "ok"
        else:
            continue
        if v["result"] != expected:
            raise ValueError(f"{name} contradicts {section}")
        yield from_vector(section, {"policies": vectors["policies"], "open_cases": [v]})
