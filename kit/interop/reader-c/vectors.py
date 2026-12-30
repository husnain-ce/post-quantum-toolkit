# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Decode the public vectors for one C process without making key files."""

import base64
import json
import struct
import subprocess
import sys


def cases(v):
    for c in v["key_cases"]:
        expected = "invalid"
        if c["valid"]:
            expected = "valid " + " ".join(c[k] for k in ("kind", "suite", "key_id"))
        yield c["id"], expected, ["key", c["text"], c.get("public", "")]
    for c in v["policy_cases"]:
        yield c["id"], "valid" if c["valid"] else "invalid", ["policy", c["text"]]
    for c in v["derive_cases"]:
        names = {
            "file-keys": ("file_key", "header", "header_key", "tag", "payload_key"),
            "unwrap": ("key", "enc", "wrapped", "file_key"),
            "signed-message": ("body_sha512", "message"),
        }[c["kind"]]
        fields = [v["keys"][c[k]] if k == "key" else bytes.fromhex(c[k]) for k in names]
        yield c["id"], "ok", [c["kind"], c["suite"], *fields]
    for c in v["open_cases"]:
        expected = c["result"]
        if expected == "ok":
            expected += f" {c['plaintext_length']} {c['plaintext_sha256']}"
        fields = [
            "open", base64.b64decode(c["file"], validate=True), v["policies"][c["policy"]],
            c["purpose"], v["keys"][c["key"]], str(c["now"]),
            str(c.get("max_plaintext", 256 << 20)), *(v["keys"][k] for k in c["signers"]),
        ]
        yield c["id"], expected, fields


def pack(data):
    return struct.pack(">I", len(data)) + data


def run(reader, path):
    with open(path, encoding="utf-8") as source:
        v = json.load(source)
    if v["format"] != "hybrid-file-crypto/v0 vectors":
        raise ValueError("format")
    inputs = bytearray()
    expected = []
    for name, result, fields in cases(v):
        expected.append((name, result))
        data = b"".join(pack(f.encode() if isinstance(f, str) else f) for f in fields)
        inputs.extend(pack(struct.pack(">I", len(fields)) + data))
    proc = subprocess.run([reader, "--cases"], input=inputs, stdout=subprocess.PIPE)
    results = proc.stdout.decode("ascii").splitlines()
    if proc.returncode or not expected or len(results) != len(expected):
        print(f"Reader returned {len(results)} results for {len(expected)} cases.", file=sys.stderr)
        return 2
    errors = 0
    for (name, want), got in zip(expected, results):
        if got != want:
            print(f"{name} expected {want}, got {got}")
            errors += 1
    print(f"{len(results)} cases, {errors} disagreements")
    return int(errors != 0)


if __name__ == "__main__":
    try:
        sys.exit(run(*sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError, struct.error):
        sys.exit("Cannot read the vector file or run the reader.")
