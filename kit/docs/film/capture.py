#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Record the run that the film shows.

  python3 docs/film/capture.py        from the folder kit/

Makes keys, seals a note with Go, opens it in all three languages, and tries
files that must be refused. Writes run.json beside this script: the bytes of the
sealed file, where each part lies, and the messages as printed. Keys stay in a
temporary folder and are not recorded.
"""
import base64
import itertools
import json
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "interop"))
import exchange  # noqa: E402

NOTE = b"Annual report\n"
PURPOSE = b"archive"
SUITE = "hybrid-x25519"


def parts(size):
    """Where each field lies: SPEC sections 5 and 6, one reader, one signer."""
    fields = [
        ("format", 4), ("suite", 2), ("policy", 32), ("policy-version", 8), ("time", 8),
        ("purpose", 1 + len(PURPOSE)), ("signed", 1), ("signer", 32), ("readers", 2),
        ("reader", 32), ("lattice", 1088), ("curve", 32), ("wrapped", 48), ("check", 32),
        ("nonce", 12), ("content", len(NOTE)), ("content-tag", 16),
        ("sign-lattice", 3309), ("sign-curve", 64),
    ]
    out, at = [], 0
    for name, length in fields:
        out.append([name, at, length])
        at += length
    if at != size:
        raise AssertionError(f"the parts add up to {at} bytes and the file has {size}")
    return out


def record(folder):
    tools = exchange.programs(folder)
    go = tools["go"]
    here = folder / "film"
    here.mkdir()
    exchange.must(go, "keygen", "encryption", "--suite", SUITE, "--out", here / "team.key")
    exchange.must(go, "keygen", "signing", "--suite", SUITE, "--out", here / "alice.key")
    exchange.must(go, "policy", "--purpose", "archive", "--suite", SUITE, "--signed", "--out", here / "policy.txt")
    (here / "report.txt").write_bytes(NOTE)
    use = ["--policy", here / "policy.txt", "--purpose", "archive"]
    to = ["--to", here / "team.key.pub"]
    exchange.must(go, "seal", *use, *to, "--sign", here / "alice.key", "--in", here / "report.txt", "--out", here / "go.hfc")
    sealed = (here / "go.hfc").read_bytes()
    where = parts(len(sealed))

    # Every writer with every reader.
    opened = {}
    for writer, reader in itertools.product(tools, tools):
        made, back = here / f"{writer}.hfc", here / f"{writer}-{reader}.txt"
        if not made.exists():
            exchange.must(tools[writer], "seal", *use, *to, "--sign", here / "alice.key", "--in", here / "report.txt", "--out", made)
        exchange.must(tools[reader], "open", *use, "--key", here / "team.key", "--trust", here / "alice.key.pub", "--in", made, "--out", back)
        if writer == "go" and made.read_bytes() != sealed:
            raise AssertionError("Open must receive the exact bytes shown in the film")
        if back.read_bytes() != NOTE:
            raise AssertionError(f"{writer} to {reader}: another text came back")
        opened[f"{writer}-{reader}"] = True

    def refused(name, data):
        (here / name).write_bytes(data)
        said = {}
        for language, tool in tools.items():
            out = here / f"{name}.{language}.out"
            code, message = exchange.run(tool, "open", *use, "--key", here / "team.key", "--trust", here / "alice.key.pub", "--in", here / name, "--out", out)
            if code != 1 or out.exists():
                raise AssertionError(f"{language} did not refuse {name}: exit {code}")
            said[language] = message.splitlines()[-1]
        return said

    content = next(at for name, at, _ in where if name == "content")
    changed = bytearray(sealed)
    changed[content + 3] ^= 0x01
    exchange.must(go, "policy", "--purpose", "archive", "--suite", SUITE, "--out", here / "unsigned.txt")
    exchange.must(go, "seal", "--policy", here / "unsigned.txt", "--purpose", "archive", *to, "--in", here / "report.txt", "--out", here / "unsigned.hfc")
    return {
        "note": NOTE.decode(),
        "policy": (here / "policy.txt").read_text().splitlines()[-1],
        "file": base64.b64encode(sealed).decode(),
        "parts": where,
        "opened": opened,
        "changed": {"at": content + 3, "message": refused("changed.hfc", bytes(changed))},
        "unsigned": {"message": refused("unsigned.hfc", (here / "unsigned.hfc").read_bytes())},
    }


def main():
    with tempfile.TemporaryDirectory(prefix="hfc-film-") as tmp:
        run = record(pathlib.Path(tmp))
    if "--check" in sys.argv[1:]:
        # Keys, IDs and times differ in every run. Everything the film states must not.
        kept = json.loads((HERE / "run.json").read_text())
        for name in ("note", "policy", "parts", "opened", "changed", "unsigned"):
            if kept[name] != run[name]:
                raise SystemExit(f"run.json is out of date: {name}")
        print("ok   the film still shows what the three programs do")
        return
    (HERE / "run.json").write_text(json.dumps(run, indent=1) + "\n")
    print(f"wrote run.json, a file of {sum(p[2] for p in run['parts'])} bytes")


if __name__ == "__main__":
    main()
