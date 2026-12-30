# SPDX-License-Identifier: Apache-2.0 OR MIT
"""One request per line keeps the library loaded. Space is linear in one file."""

import base64
import hashlib
import json
import sys

import hybrid_file_crypto as hfc


def run(r):
    if r["op"] == "policy":
        hfc.Policy.parse(r["text"])
        return "ok"
    if r["op"] == "key":
        key = hfc.parse_key(r["text"])
        if (
            isinstance(key, hfc.DecryptionKey | hfc.SigningKey)
            and key.public.to_text() != r["public"]
        ):
            return "ok different-public"
        return f"ok {key.KIND} {key.suite} {key.id.hex()}"

    data = base64.b64decode(r["file"], validate=True)
    policy = hfc.Policy.parse(r["policy"])
    if r["op"] == "seal":
        sealed = hfc.seal(
            data,
            policy=policy,
            purpose=r["purpose"],
            now=r["now"],
            recipients=[hfc.EncryptionKey.parse(k) for k in r["recipients"]],
            signing_key=hfc.SigningKey.parse(r["sign"]) if r["sign"] else None,
        )
        return "sealed " + base64.b64encode(sealed).decode("ascii")
    if r["op"] != "open":
        raise ValueError("unknown request")
    plain = hfc.open(
        data,
        policy=policy,
        purpose=r["purpose"],
        now=r["now"],
        max_plaintext=r["limit"],
        key=hfc.DecryptionKey.parse(r["key"]),
        trusted_signers=[hfc.VerificationKey.parse(k) for k in r["signers"]],
    ).plaintext
    return f"ok {len(plain)} {hashlib.sha256(plain).hexdigest()}"


def serve(reader):
    for line in sys.stdin.buffer:
        try:
            print(reader(json.loads(line)), flush=True)
        except hfc.HybridFileError as error:
            print(error.kind, flush=True)


if __name__ == "__main__":
    serve(run)
