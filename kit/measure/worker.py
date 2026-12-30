# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Python kit calls. Only this child needs the kit's cryptography dependency."""

import json
import os
import resource
import sys
from pathlib import Path
from time import perf_counter_ns as clock

import hybrid_file_crypto as hfc
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def profile_readers(suite, recipients):
    # Keep instrumentation out of the samples used for fitting.
    import cProfile
    import pstats

    hfc.DecryptionKey.generate(suite)
    profile = cProfile.Profile()
    profile.runcall(lambda: [hfc.DecryptionKey.generate(suite) for _ in range(recipients)])
    stats = pstats.Stats(profile).strip_dirs()
    rows = {}
    for (file, _, name), (_, calls, _, cumulative, _) in stats.stats.items():
        if file == "hybrid_p384.py" and name in ("_halves", "new_seed", "public_bytes"):
            rows[name] = dict(calls=calls, cumulative_ns=round(cumulative * 1e9))
    return dict(total_ns=round(stats.total_tt * 1e9), functions=rows)


def fixture(sizes, suite, purpose):
    # Every opener gets the same input without a seal in its RSS history.
    os.umask(0o077)
    key = hfc.DecryptionKey.generate(suite)
    policy = hfc.Policy.new(hfc.Purpose(purpose, write=suite, read=(suite,), signed=False))
    Path("reader").write_text(key.secret_text())
    Path("policy").write_text(policy.to_text())
    for n in sizes:
        file = hfc.seal(b"Z" * n, policy=policy, purpose=purpose, recipients=[key.public])
        Path(f"{n}.hfc").write_bytes(file)


def read_fixture(n, purpose):
    key = hfc.DecryptionKey.parse(Path("reader").read_bytes())
    policy = hfc.Policy.parse(Path("policy").read_bytes())
    file = Path(f"{n}.hfc").read_bytes()
    plain = hfc.open(file, policy=policy, purpose=purpose, key=key).plaintext
    if len(plain) != n or plain.count(b"Z") != n:
        raise ValueError("Wrong content")
    return {"size": n, "wire": len(file)}


def kit_case(suite, purpose, recipients, signed, times):
    policy = hfc.Policy.new(hfc.Purpose(purpose, write=suite, read=(suite,), signed=signed))
    start = clock()
    keys = [hfc.DecryptionKey.generate(suite) for _ in range(recipients)]
    times["reader_ns"] = clock() - start
    if signed:
        start = clock()
        signer = hfc.SigningKey.generate(suite)
        times["signer_ns"] = clock() - start
    else:
        signer = None
    to = [k.public for k in keys]
    trust = [signer.public] if signer else []

    def seal(data):
        return hfc.seal(data, policy=policy, purpose=purpose, recipients=to, signing_key=signer)

    def unseal(file):
        return hfc.open(
            file, policy=policy, purpose=purpose, key=keys[0], trusted_signers=trust
        ).plaintext

    return seal, unseal


def sample(n, calls, seal_only):
    data = b"Z" * n
    if calls is None:
        aes = AESGCM(AESGCM.generate_key(bit_length=256))
        nonce = os.urandom(12)
        start = clock()
        file = aes.encrypt(nonce, data, None)
        sealed = clock()
        plain = aes.decrypt(nonce, file, None)
        opened = clock()
    else:
        seal, unseal = calls
        start = clock()
        file = seal(data)
        sealed = clock()
        if seal_only:
            return {"size": n, "wire": len(file)}
        plain = unseal(file)
        opened = clock()
    if data != plain:
        raise ValueError("Wrong content")
    return {"size": n, "wire": len(file), "seal_ns": sealed - start, "open_ns": opened - sealed}


def run(mode, suite, purpose, recipients, signed, sizes):
    if mode == "profile":
        return profile_readers(suite, recipients)
    if mode == "fixture":
        fixture(sizes, suite, purpose)
        return {}
    if mode == "open":
        return {"samples": [read_fixture(sizes[0], purpose)]}

    def setup(count, times):
        return None if suite == "aes" else kit_case(suite, purpose, count, signed, times)

    if mode == "time":
        sample(1024, setup(1, {}), False)
    result = {}
    calls = setup(recipients, result)
    result["samples"] = [sample(n, calls, mode == "seal") for n in sizes]
    return result


if __name__ == "__main__":
    result = run(**json.load(sys.stdin))
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    result["rss"] = peak if sys.platform == "darwin" else peak * 1024
    print(json.dumps(result))
