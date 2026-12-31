# SPDX-License-Identifier: Apache-2.0 OR MIT
# One batch per reader. Arguments live until the final call. No sockets or
# generated input files. Space is O(batch size), time O(bytes processed).
import ctypes as ct
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

import hybrid_file_crypto as hfc

HERE = Path(__file__).resolve().parent
C = HERE.parent / "reader-c"
RUST = HERE.parents[1] / "rust"


def go(folder, *args, capture=False):
    # A cache of its own, so that a run neither uses nor fills the usual one.
    cache = folder / "cache"
    return subprocess.run(
        [os.environ["GO"], *args],
        cwd=HERE / "go",
        check=True,
        capture_output=capture,
        env=dict(
            os.environ,
            GOCACHE=str(cache),
            GOTMPDIR=str(folder),
            GOFLAGS="-p=2 -mod=readonly -buildvcs=false",
        ),
    )


def static():
    with tempfile.TemporaryDirectory(dir=HERE) as name:
        folder = Path(name)
        root = Path(go(folder, "env", "GOROOT", capture=True).stdout.decode().strip())
        result = subprocess.check_output(
            [root / "bin/gofmt", "-l", "."], cwd=HERE / "go"
        )
        if result:
            raise ValueError(result)
        go(folder, "build", "-o", folder / "driver", "./...")
        go(folder, "vet", "./...")
        go(folder, "test", "-race", "-count=1", "./...")
        print("Go format, build and vet passed")
        subprocess.run(
            [
                os.environ["NODE"],
                HERE / "../../typescript/node_modules/typescript/bin/tsc",
                "-p",
                "tsconfig.json",
                "--noEmit",
                "false",
                "--outDir",
                folder / "ts",
            ],
            cwd=HERE,
            check=True,
        )
        print("TypeScript build passed")


def build(folder):
    go(folder, "build", "-o", folder / "driver", ".")
    subprocess.run(
        [
            os.environ["CARGO"],
            "build",
            "--quiet",
            "--release",
            "--locked",
            "--offline",
            "--target-dir",
            RUST / "target",
            "--example",
            "model-driver",
        ],
        cwd=RUST,
        check=True,
    )
    ssl = Path(os.environ["OPENSSL"])
    subprocess.run(
        [
            os.environ["CC"],
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-fPIC",
            "-shared",
            "-I",
            ssl / "include",
            "-L",
            os.environ.get("OPENSSL_LIBDIR") or ssl / "lib",
            "envelope.c",
            "policy.c",
            "keys.c",
            "suites.c",
            "hpke.c",
            "signature.c",
            "-lcrypto",
            "-o",
            folder / "reader.so",
        ],
        cwd=C,
        check=True,
    )


class Bytes(ct.Structure):
    _fields_ = [("p", ct.c_char_p), ("n", ct.c_size_t)]

    @classmethod
    def view(cls, data):
        if isinstance(data, str):
            data = data.encode()
        return cls(data, len(data))


# Both structures follow reader-c/reader.h. The C routine borrows the views for
# one call.
class Policy(ct.Structure):
    _fields_ = [
        ("id", ct.c_ubyte * 32),
        ("version", ct.c_uint64),
        ("min_version", ct.c_uint64),
        ("allowed", ct.c_uint),
        ("require_signature", ct.c_bool),
    ]


class Request(ct.Structure):
    _fields_ = [
        ("file", Bytes),
        ("purpose", Bytes),
        ("key", Bytes),
        ("policy", Policy),
        ("trust", ct.POINTER(Bytes)),
        ("count", ct.c_size_t),
        ("now", ct.c_uint64),
        ("limit", ct.c_uint64),
    ]


def c_answers(folder, c, calls):
    library = ct.CDLL(str(folder / "reader.so"))
    reader = library.open_file
    reader.argtypes = (ct.POINTER(Request), ct.c_char_p)
    reader.restype = ct.c_char_p
    select = library.select_policy
    select.argtypes = (Bytes, Bytes)
    select.restype = Policy
    files = [Bytes.view(data) for data in c.data]
    policies = [Bytes.view(rule) for rule in c.policies]
    keys = {k: Bytes.view(c.texts[k]) for k in c.decrypt}
    trust = {k: ct.pointer(Bytes.view(c.texts[k])) for k in c.verify}
    for a in calls:
        purpose = Bytes.view(a.purpose)
        req = Request(
            files[a.file],
            purpose,
            keys[a.key],
            select(policies[a.policy], purpose),
            trust.get(a.trust),
            int(bool(a.trust)),
            a.now,
            a.limit,
        )
        yield reader(ct.byref(req), ct.create_string_buffer(96)).decode("ascii")


def python_answers(c, calls):
    policies = [hfc.Policy.parse(p) for p in c.policies]
    for a in calls:
        try:
            o = hfc.open(
                c.data[a.file],
                policy=policies[a.policy],
                purpose=a.purpose,
                key=c.decrypt[a.key],
                trusted_signers=[c.verify[a.trust]] if a.trust else [],
                now=a.now,
                max_plaintext=a.limit,
            )
        except hfc.HybridFileError as error:
            if error.kind == "failed":
                yield "failed " + hashlib.sha256(str(error).encode()).hexdigest()
            else:
                yield str(error.kind)
            continue
        signer = o.signer.id.hex() if o.signer else "-"
        recipients = ",".join(k.hex() for k in o.recipient_ids)
        yield (
            f"ok {len(o.plaintext)} {hashlib.sha256(o.plaintext).hexdigest()} "
            f"{o.suite} {o.policy_id.hex()} {o.policy_version} {o.time} "
            f"{o.purpose} {signer} {recipients}"
        )


def answers(folder, c, calls):
    batch = c.batch(calls)
    node = [
        os.environ["NODE"],
        "--disable-warning=ExperimentalWarning",
        HERE / "driver.mts",
    ]
    programs = {
        "go": [folder / "driver"],
        "typescript": node,
        "rust": [RUST / "target/release/examples/model-driver"],
    }
    for name, command in programs.items():
        output = subprocess.check_output(command, input=batch, timeout=45)
        yield name, output.decode("ascii").splitlines()
    yield "python", list(python_answers(c, calls))
    yield "c", list(c_answers(folder, c, calls))
