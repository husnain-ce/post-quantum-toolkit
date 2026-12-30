#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Make the run that the film tells.

  python3 docs/video/capture.py            from the folder kit/, writes run.json
  python3 docs/video/capture.py --check    runs it all again and compares

Seals a small list of salaries with the Go command. Opens that same file with the
Python and the TypeScript command. Then changes one byte and asks all three to open
it. The keys stay in a temporary folder and are not recorded.
"""
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
KIT = HERE.parent.parent
sys.path.insert(0, str(KIT / "interop"))
import exchange  # noqa: E402

# Invented names and amounts.
TEXT = b"Salaries\nAmira  4,200\nJonas  3,950\nMei    4,600\n"
PURPOSE = "payroll"
SUITE = "hybrid-x25519"
SHOWN = {"go": "hfc", "python": "python -m hybrid_file_crypto", "typescript": "hfc"}


def key_exchanges():
    """The two key exchanges of the suite, from the table in SPEC.md."""
    rows = [[cell.strip() for cell in line[1:-1].split("|")]
            for line in (KIT / "SPEC.md").read_text().splitlines() if line.startswith("|")]
    column = next(i for row in rows for i, cell in enumerate(row) if cell.endswith(f"`{SUITE}`"))
    kems = next(row for row in rows if row[0] == "Key exchange")
    new, old = re.match(r"(\S+) with (\S+)", kems[column]).groups()
    return {"new": new, "old": old}


def record(folder):
    # The commands run in another folder, so a relative path has to become a full one.
    tools = {language: [str(pathlib.Path(part).resolve()) if "/" in part and pathlib.Path(part).exists() else part for part in command]
             for language, command in exchange.programs(folder).items()}
    env = dict(os.environ, PYTHONPATH=str(KIT / "python/src"))

    def run(language, *args):
        """Runs in the folder, so the recorded words are the words that ran."""
        done = subprocess.run([*tools[language], *args], cwd=folder, capture_output=True, text=True, env=env, timeout=120)
        # Node adds its own warning about new functions. That is not our program speaking.
        said = [line for line in done.stderr.splitlines() if not line.startswith(("(node:", "(Use `node "))]
        return {"command": f"{SHOWN[language]} {shlex.join(args)}", "exit": done.returncode, "said": "\n".join(said).strip()}

    def must(language, *args):
        step = run(language, *args)
        if step["exit"]:
            raise AssertionError(f"{step['command']}: exit {step['exit']}: {step['said']}")
        return step

    (folder / "salaries.txt").write_bytes(TEXT)
    must("go", "keygen", "encryption", "--suite", SUITE, "--out", "office.key")
    must("go", "keygen", "signing", "--suite", SUITE, "--out", "sender.key")
    must("go", "policy", "--purpose", PURPOSE, "--suite", SUITE, "--signed", "--out", "policy.txt")
    rules = ["--policy", "policy.txt", "--purpose", PURPOSE]
    sealed = must("go", "seal", *rules, "--to", "office.key.pub", "--sign", "sender.key", "--in", "salaries.txt", "--out", "salaries.hfc")
    file = (folder / "salaries.hfc").read_bytes()

    def open_with(language, name, out):
        return run(language, "open", *rules, "--key", "office.key", "--trust", "sender.key.pub", "--in", name, "--out", out)

    opened = {}
    for language in tools:
        step = open_with(language, "salaries.hfc", f"{language}.txt")
        if step["exit"]:
            raise AssertionError(f"{language} did not open the file: {step['said']}")
        opened[language] = {**step, "text": (folder / f"{language}.txt").read_text()}

    # One byte in the middle of the list itself.
    changed = bytearray(file)
    at = len(file) - 3309 - 64 - 16 - len(TEXT) // 2
    changed[at] ^= 1
    (folder / "changed.hfc").write_bytes(changed)
    refused = {}
    for language in tools:
        out = folder / f"changed-{language}.txt"
        step = open_with(language, "changed.hfc", out.name)
        refused[language] = {**step, "wrote_a_file": out.exists()}

    return {
        "suite": SUITE,
        "names": key_exchanges(),
        "text": TEXT.decode(),
        "policy": (folder / "policy.txt").read_text().splitlines()[-1],
        "sealed": {**sealed, "bytes": len(file)},
        "opened": opened,
        "changed": {"at": at, "bytes": sum(a != b for a, b in zip(file, changed)), "refused": refused},
    }


def main():
    with tempfile.TemporaryDirectory(prefix="hfc-video-") as tmp:
        run = record(pathlib.Path(tmp).resolve())
    kept = HERE / "run.json"
    if "--check" in sys.argv[1:]:
        old = json.loads(kept.read_text())
        wrong = [name for name in {*old, *run} if old.get(name) != run.get(name)]
        if wrong:
            raise SystemExit(f"run.json is out of date: {', '.join(sorted(wrong))}")
        print("ok   a fresh run gives what run.json says")
        return
    kept.write_text(json.dumps(run, indent=1) + "\n")
    print(f"wrote run.json, a file of {run['sealed']['bytes']} bytes")


if __name__ == "__main__":
    main()
