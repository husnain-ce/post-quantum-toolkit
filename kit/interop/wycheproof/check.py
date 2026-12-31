#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Ask the cryptography under each library the questions of Project Wycheproof.

  python3 interop/wycheproof/check.py        from the folder kit/

Wycheproof is a public collection of hard cases, kept by C2SP. Go fetches it as a
module with a fixed version and hash. An answer that differs from the collection
is an error, unless one of the rules in `expected` says why this format is
stricter.
"""
import collections
import json
import os
import pathlib
import shlex
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16
)
FIELD_25519 = 2**255 - 19
OK, REFUSED, EITHER, NOT_ASKED = "ok", "refused", "either", "not asked"


def number(text):
    """A private number as 48 bytes. The collection adds or drops leading zeros."""
    return f"{int(text, 16):096x}"


def cases(folder):
    """Yield (area, id, question, expected answer, reason for a stricter rule)."""

    def load(name):
        document = json.loads((folder / f"{name}_test.json").read_text())
        for group in document["testGroups"]:
            for test in group["tests"]:
                yield group, test, f"{name}/{test['tcId']}"

    def plain(test, value=""):
        return {"valid": f"{OK} {value}".strip(), "invalid": REFUSED, "acceptable": EITHER}[test["result"]]

    for size in ("768", "1024"):
        area = f"ML-KEM-{size}"
        for _, t, name in load(f"mlkem_{size}_keygen_seed"):
            yield area, name, {"op": "mlkem-public", "set": size, "seed": t["seed"]}, plain(t, t["ek"]), None
        for _, t, name in load(f"mlkem_{size}_encaps"):
            yield area, name, {"op": "mlkem-check", "set": size, "public": t["ek"]}, plain(t), None
        for _, t, name in load(f"mlkem_{size}"):
            question = {"op": "mlkem-open", "set": size, "seed": t["seed"], "ciphertext": t["c"]}
            yield area, name, question, plain(t, t["K"]), None

    for _, t, name in load("hpke_mlkem1024_decrypt"):
        question = {"op": "hpke-open", "seed": t["skRm"], "enc": t["enc"], "info": t["info"]}
        question |= {"associated": t["aad"], "ciphertext": t["ct"]}
        yield "HPKE with ML-KEM-1024", name, question, plain(t, t["pt"]), None

    for size in ("65", "87"):
        area = f"ML-DSA-{size}"
        for g, t, name in load(f"mldsa_{size}_verify"):
            question = {"op": "mldsa-verify", "set": size, "public": g["publicKey"], "message": t["msg"]}
            question |= {"context": t.get("ctx", ""), "signature": t["sig"]}
            yield area, name, question, plain(t), None
        seen = set()
        for g, t, name in load(f"mldsa_{size}_sign_seed"):
            # The libraries sign with fresh randomness, so only the key can be compared.
            if g["privateSeed"] not in seen and g.get("publicKey"):
                seen.add(g["privateSeed"])
                yield area, name, {"op": "mldsa-public", "set": size, "seed": g["privateSeed"]}, f"ok {g['publicKey']}", None

    for g, t, name in load("ed25519"):
        question = {"op": "ed25519-verify", "public": g["publicKey"]["pk"], "message": t["msg"], "signature": t["sig"]}
        yield "Ed25519", name, question, plain(t), None

    for g, t, name in load("ecdsa_secp384r1_sha384_p1363"):
        question = {"op": "p384-verify", "public": g["publicKey"]["uncompressed"], "message": t["msg"], "signature": t["sig"]}
        reason = None
        if t["result"] == "valid" and int(t["sig"][96:], 16) > (P384_ORDER - 1) // 2:
            reason = "large s, refused by section 6"
        yield "ECDSA P-384", name, question, plain(t), reason

    for _, t, name in load("ecdh_secp384r1_ecpoint"):
        question = {"op": "p384-agree", "key": number(t["private"]), "public": t["public"]}
        reason = "compressed point, refused by section 3.2" if t["public"][:2] in ("02", "03") else None
        yield "ECDH P-384", name, question, plain(t, t["shared"]), reason

    for _, t, name in load("x25519"):
        question = {"op": "x25519-agree", "key": t["private"], "public": t["public"]}
        reason = None
        if int.from_bytes(bytes.fromhex(t["public"]), "little") >= FIELD_25519:
            reason = "second spelling of a key, refused by section 3.2"
        # The collection leaves both answers open for an all-zero secret. Section
        # 3.2 does not: everybody refuses it. All other results have to be right.
        expected = f"ok {t['shared']}" if int(t["shared"], 16) else REFUSED
        yield "X25519", name, question, expected, reason

    for size, longest in (("256", 32), ("384", 48)):
        for _, t, name in load(f"hkdf_sha{size}"):
            # The format never asks for more than one block.
            if t["size"] <= longest:
                question = {"op": "hkdf", "set": size, "key": t["ikm"], "salt": t["salt"], "info": t["info"]}
                yield f"HKDF-SHA{size}", name, question | {"size": t["size"]}, plain(t, t["okm"]), None

    for g, t, name in load("aes_gcm"):
        if (g["keySize"], g["ivSize"], g["tagSize"]) == (256, 96, 128):
            question = {"op": "gcm-open", "key": t["key"], "nonce": t["iv"], "associated": t["aad"]}
            yield "AES-256-GCM", name, question | {"ciphertext": t["ct"] + t["tag"]}, plain(t, t["msg"]), None


def judge(answer, expected, reason):
    """Return a complaint, or None. A reason means that only a refusal is right."""
    if reason:
        return None if answer == REFUSED else f"accepted, although: {reason}"
    if expected == EITHER or answer == expected:
        return None
    return f"answered {answer[:40]}, expected {expected[:40]}"


def vectors():
    given = os.environ.get("WYCHEPROOF")
    if given:
        return pathlib.Path(given)
    module = "github.com/c2sp/wycheproof"
    go = os.environ.get("GO", "go")
    subprocess.run([go, "mod", "download", module], cwd=HERE / "go", check=True)
    found = subprocess.run(
        [go, "list", "-m", "-f", "{{.Dir}}", module], cwd=HERE / "go", check=True, capture_output=True, text=True
    )
    return pathlib.Path(found.stdout.strip()) / "testvectors_v1"


# Which programs apply a rule of the format themselves. The programs for Go and
# Rust call the packages directly, and the library adds the rules around them. The
# shared vectors test all rules in every library.
RULES = {
    "go": ("compressed point",),
    "python": ("compressed point", "large s"),
    "typescript": ("compressed point", "large s", "second spelling"),
    "rust": (),
}


def programs():
    node = shlex.quote(os.environ.get("NODE", "node"))
    rust = HERE.parents[1] / "rust/Cargo.toml"
    return {
        "go": [os.environ.get("GO", "go"), "run", "."],
        "python": [sys.executable, "-B", str(HERE / "adapter.py")],
        "typescript": [*shlex.split(node), "--disable-warning=ExperimentalWarning", str(HERE / "adapter.mts")],
        "rust": [
            *(os.environ.get("CARGO", "cargo"), "run", "--quiet", "--release", "--locked"),
            *("--manifest-path", str(rust), "--example", "wycheproof-adapter"),
        ],
    }


def ask(command, folder, questions):
    text = "".join(json.dumps(q) + "\n" for q in questions)
    done = subprocess.run(command, cwd=folder, input=text, capture_output=True, text=True, timeout=300)
    answers = done.stdout.splitlines()
    if done.returncode or len(answers) != len(questions):
        raise SystemExit(f"{command[0]}: exit {done.returncode}, {len(answers)} answers\n{done.stderr[-2000:]}")
    return [a.strip() for a in answers]


def main():
    table = list(cases(vectors()))
    areas = collections.Counter(area for area, *_ in table)
    failed = 0
    for name, command in programs().items():
        answers = ask(command, HERE / "go" if name == "go" else HERE, [q for _, _, q, _, _ in table])
        complaints, stricter, not_asked = [], 0, collections.Counter()
        for (area, case, _, expected, reason), answer in zip(table, answers):
            if answer == NOT_ASKED:
                not_asked[area] += 1
                continue
            if reason and not reason.startswith(RULES[name]):
                reason = None
            stricter += bool(reason)
            complaint = judge(answer, expected, reason)
            if complaint:
                complaints.append(f"  {case}: {complaint}")
        failed += len(complaints)
        print(f"{name}: {len(table) - not_asked.total()} cases, {len(complaints)} wrong, {stricter} refused by our own rules")
        for area, count in not_asked.items():
            print(f"  {area}: {count} cases not asked, the package has no call for them")
        for complaint in complaints[:20]:
            print(complaint)
    print(", ".join(f"{area} {count}" for area, count in areas.items()))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
