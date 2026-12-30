#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Record the run that the film shows.

  python3 docs/video/capture.py          from the folder that holds go.mod
  python3 docs/video/capture.py --check  repeat it and compare with run.json

Starts the two servers named below on 127.0.0.1, puts a small relay in front of
the first, and lets testssl.sh scan it. The relay keeps the offer with which
testssl.sh asked for TLS 1.2. Then this script sends that offer again itself,
once as it was and once without one cipher suite. It contacts no other host.
Needs Go and testssl.sh. GO, TESTSSL and TESTSSL_NAMES can name them and the
file cipher-mapping.txt that comes with testssl.sh.
"""
import collections
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RECORDING = "docs/scores/testssl.json"
TWINS = ("two-silent-a", "two-silent-b")
OLD = "TLS_RSA_WITH_AES_128_GCM_SHA256"
LOOPBACK = "127.0.0.1"


def cipher_names():
    """The IANA name of each suite, from the table that testssl.sh brings."""
    program = pathlib.Path(shutil.which(os.environ.get("TESTSSL", "testssl.sh")) or "testssl.sh").resolve()
    places = [program.parent / "etc", program.parent.parent / "etc", program.parent.parent / "libexec" / "etc"]
    table = os.environ.get("TESTSSL_NAMES") or next((p / "cipher-mapping.txt" for p in places if (p / "cipher-mapping.txt").exists()), None)
    if not table:
        raise SystemExit("set TESTSSL_NAMES to the cipher-mapping.txt of testssl.sh")
    names = {}
    for line in pathlib.Path(table).read_text().splitlines():
        m = re.match(r"\s*0x(\w\w),0x(\w\w) - (\S+)\s+(\S+)", line)
        if m:
            names[(m[1] + m[2]).lower()] = m[4] if m[4] != "-" else m[3]
    names["00ff"] = "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"
    return names


def read_offer(record):
    """Version, cipher suites and extension numbers of a ClientHello, or None."""
    if len(record) < 50 or record[0] != 22 or record[5] != 1:
        return None
    at = 43
    at += 1 + record[at]
    size = int.from_bytes(record[at:at + 2])
    suites = [record[i:i + 2].hex() for i in range(at + 2, at + 2 + size, 2)]
    start, at = at, at + 2 + size
    at += 1 + record[at] + 2
    extensions = []
    while at + 4 <= len(record):
        extensions.append(int.from_bytes(record[at:at + 2]))
        at += 4 + int.from_bytes(record[at + 2:at + 4])
    return {"version": record[9:11].hex(), "suites": suites, "extensions": extensions, "at": start}


def without(record, suite):
    """The same offer with one cipher suite taken out and the lengths put right."""
    offer = read_offer(record)
    at = offer["at"] + 2 + 2 * offer["suites"].index(suite)
    out = bytearray(record[:at] + record[at + 2:])
    for where, size in ((3, 2), (6, 3), (offer["at"], 2)):
        value = int.from_bytes(out[where:where + size]) - 2
        out[where:where + size] = value.to_bytes(size)
    return bytes(out)


def ask(port, record):
    """Send an offer and read until the server closes or has said its hello."""
    back = b""
    with socket.create_connection((LOOPBACK, port), timeout=10) as s:
        s.sendall(record)
        while len(back) < 200:
            data = s.recv(65536)
            if not data:
                break
            back += data
    if not back:
        return {"answer": "none", "bytes": 0}
    if back[0] != 22 or back[5] != 2:
        return {"answer": "alert", "bytes": len(back)}
    at = 43
    at += 1 + back[at]
    return {"answer": "hello", "version": back[9:11].hex(), "suite": back[at:at + 2].hex()}


def relay(port, seen):
    """Pass connections on to port, and note each offer and how much came back."""
    def serve(client):
        with client, socket.create_connection((LOOPBACK, port)) as server:
            note = {"offer": client.recv(65536), "back": 0}
            seen.append(note)
            server.sendall(note["offer"])

            def up():
                try:
                    while data := client.recv(65536):
                        server.sendall(data)
                    server.shutdown(socket.SHUT_WR)
                except OSError:
                    pass  # either side may hang up first
            threading.Thread(target=up, daemon=True).start()
            try:
                while data := server.recv(65536):
                    note["back"] += len(data)
                    client.sendall(data)
            except OSError:
                pass

    def accept():
        while True:
            client, _ = door.accept()
            threading.Thread(target=serve, args=(client,), daemon=True).start()
    door = socket.create_server((LOOPBACK, 0))
    threading.Thread(target=accept, daemon=True).start()
    return door.getsockname()[1]


def scan(port, ca, folder):
    """Run testssl.sh with the arguments of the recording and return its report."""
    recorded = json.loads((ROOT / RECORDING).read_text())
    report = folder / "report.json"
    values = {"{report}": str(report), "{ca}": str(ca), "{port}": str(port)}
    args = json.loads(recorded["command"])[0]
    for name, value in values.items():
        args = [a.replace(name, value) for a in args]
    args[0] = os.environ.get("TESTSSL", args[0])
    done = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
    if done.returncode >= 242 or not report.exists():
        raise SystemExit(f"testssl.sh stopped with status {done.returncode}\n{done.stdout[-2000:]}")
    plain = re.sub(r"\x1b\[[0-9;]*m", "", done.stdout)
    lines = [[a, " ".join(b.split())] for a, b in re.findall(r"^ (SSLv2|SSLv3|TLS 1(?:\.[123])?)\s+(\S.*?)\s*$", plain, re.M)]
    version = re.search(r"version (\S+) from", plain)[1]
    return version, lines


def scores(program):
    """Every answered fact of the recording with the verdict pqplay gives it."""
    full = json.loads(subprocess.run([program, "score", ROOT / RECORDING, "--format", "json"], check=True, capture_output=True).stdout)["results"][0]
    answers = [[r["scenario"], f["question"], f["answer"], f["verdict"]]
               for r in full["runs"] for f in r["facts"] if f["verdict"] in ("right", "wrong", "overclaim", "abstained")]
    counted = collections.Counter(a[3] for a in answers)
    if any(counted[v] != full["counts"][v] for v in ("right", "wrong", "overclaim", "abstained")):
        raise AssertionError("the answers do not add up to the counts")
    return {"file": RECORDING, "tool": full["tool"], "version": re.search(r"version (\S+)", full["version"])[1],
            "servers": len(full["runs"]), "counts": full["counts"], "answers": answers}


def record(folder):
    program = folder / "pqplay"
    subprocess.run([os.environ.get("GO", "go"), "build", "-trimpath", "-buildvcs=false", "-o", program, "./cmd/pqplay"], cwd=ROOT, check=True)
    names = cipher_names()
    old = next(k for k, v in names.items() if v == OLD)
    ca = folder / "lab.pem"
    lab = subprocess.Popen([program, "up", "--only", ",".join(TWINS), "--base", "0", "--json", "--truth", "--ca", ca],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        servers = {}
        for _ in TWINS:
            row = json.loads(lab.stdout.readline())
            servers[row["scenario"]["id"]] = row
        ports = {name: servers[name]["port"] for name in TWINS}
        seen = []
        version, lines = scan(relay(ports[TWINS[0]], seen), ca, folder)

        # The offer that asked for TLS 1.2 and nothing newer, with the old suite in it.
        offers = [(note, read_offer(note["offer"])) for note in seen]
        with_old = [note for note, o in offers if o and old in o["suites"]]
        asked = next(note for note, o in offers if o and old in o["suites"] and o["version"] == "0303" and 43 not in o["extensions"])
        offer = asked["offer"]
        shorter = without(offer, old)
        replies = {name: {"whole": ask(ports[name], offer), "shorter": ask(ports[name], shorter)} for name in TWINS}
    finally:
        lab.terminate()
        lab.wait()

    # What differs behind the filter is written in the source of the two servers.
    source = (ROOT / "scenarios/twofaced/twofaced.go").read_text()
    behind = {m[1]: m[2] == "true" for m in re.finditer(r'silentTwin\(\d+, "([\w-]+)", "[\w-]+", (true|false)\)', source)}
    facts = {name: {f["question"]: f["answer"] for f in servers[name]["scenario"]["facts"]} for name in TWINS}
    if with_old and any(note["back"] for note in with_old):
        raise AssertionError("an offer with the old suite got an answer")
    return {
        "scan": {"tool": "testssl.sh", "version": version, "server": TWINS[0],
                 # The part on protocols has one line for each version. What follows comes from later parts.
                 "lines": lines[:6], "later": lines[6:],
                 "offers_with_old_suite": len(with_old), "bytes_back": sum(n["back"] for n in with_old)},
        "offer": {"record": offer.hex(), "shorter": shorter.hex(), "old": old,
                  "suites": [[s, names[s]] for s in read_offer(offer)["suites"]]},
        "replies": replies,
        "facts": facts,
        "behind": {name: behind[name] for name in TWINS},
        "score": scores(program),
    }


def main():
    with tempfile.TemporaryDirectory(prefix="pqplay-film-") as tmp:
        run = record(pathlib.Path(tmp))
    kept = HERE / "run.json"
    if "--check" in sys.argv[1:]:
        old = json.loads(kept.read_text())
        # The offer holds random bytes and names. All the rest must be the same.
        for each in (old, run):
            each["offer"].pop("record")
            each["offer"].pop("shorter")
        for name in run:
            if old[name] != run[name]:
                raise SystemExit(f"run.json is out of date: {name}")
        print("ok   the film still shows what the servers and the scanner do")
        return
    text = json.dumps(run, indent=1)
    # One pair or row to a line keeps the file readable.
    text = re.sub(r"\[\s+((?:\"[^\"]*\",\s+)*\"[^\"]*\")\s+\]", lambda m: "[" + re.sub(r",\s+", ", ", m[1]) + "]", text)
    kept.write_text(text + "\n")
    print(f"wrote run.json, {len(run['offer']['suites'])} suites offered and {len(run['score']['answers'])} answers scored")


if __name__ == "__main__":
    main()
