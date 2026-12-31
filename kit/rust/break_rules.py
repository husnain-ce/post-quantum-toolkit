#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Breaks one rule of the Rust library at a time and sees whether a test fails.

    python3 -B break_rules.py

It works in a temporary copy of the kit and never changes this one. It needs git,
cargo and the crates in cargo's cache, and takes a minute or two.
Each entry of CHANGES is a section of SPEC.md with a short name, a file in src,
the text to replace and the new text. SAME lists the changes that no caller can
see, with the reason. Any other change that all tests survive is an error, and so
is one in SAME that a test notices.
"""

import os
import queue
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]

SAME = {
    "3.1 seed checked for P-384": "nobody can make such a seed: about 1 in 2^194 is refused",
    "3.2.1 length": "the base64 decoder refuses the key next, with the same error",
    "7.3 unwanted signature": "no signer can be trusted here, so step 4 refuses the file with the same error",
    "7.4 signer suite": "the ID covers the suite, so another suite has another ID",
}

CHANGES = [
    (
        "3.1 seed checked for P-384",
        "suites/kem.rs",
        "            check_p384_seed(seed)?;\n            public_key_of",
        "            public_key_of",
    ),
    (
        "3.2.1 length",
        "keys.rs",
        "if encoded.len() != Base64UrlUnpadded::encoded_len(&data)",
        "if false",
    ),
    (
        "3.2.3 X25519 border low",
        "suites/kem.rs",
        "*low >= 0xed",
        "*low >= 0xec",
    ),
    (
        "3.2.3 X25519 border high",
        "suites/kem.rs",
        "*low >= 0xed",
        "*low > 0xed",
    ),
    (
        "3.2.3 X25519 of the sender",
        "suites/kem.rs",
        "            check_x25519(enc)?;\n",
        "",
    ),
    (
        "5.3 zero X25519 result",
        "suites/kem.rs",
        "            check_contributes(public)?;\n",
        "",
    ),
    (
        "3.2.4 P-384 point checked",
        "suites/signature.rs",
        "p384_key(public.last_chunk::<P384_POINT>().ok_or(Invalid)?).map(drop)",
        "Ok(())",
    ),
    (
        "3.3 ID covers the suite",
        "keys.rs",
        "            &suite.number().to_be_bytes(),\n",
        "",
    ),
    (
        "3.4 checksum",
        "keys.rs",
        "if sum != check(suite, kind, &data)",
        "if false",
    ),
    (
        "3.4 kind",
        "keys.rs",
        "if word != kind.word()",
        "if false",
    ),
    (
        "3.4 one key only",
        "keys.rs",
        "if found.replace(line).is_some()",
        "if found.replace(line).is_none() && false",
    ),
    (
        "3.4 stray CR",
        "keys.rs",
        "if line.contains('\\r')",
        "if false",
    ),
    (
        "4.1 text limit",
        "policy/parse.rs",
        "text.len() > MAX_TEXT",
        "text.len() >= MAX_TEXT",
    ),
    (
        "4.2 purposes",
        "policy/parse.rs",
        "policy.rules.len() == MAX_PURPOSES",
        "policy.rules.len() == MAX_PURPOSES + 1",
    ),
    (
        "4.3 fresh ID",
        "policy.rs",
        '        random(&mut id).map_err(|_| {\n            Error::new(ErrorKind::Failed, "This system could not make a policy ID.")\n        })?;\n',
        "        let _ = random(&mut [0; 1]);\n        id[0] = 1;\n",
    ),
    (
        "4.4 unique names",
        "policy/parse.rs",
        "if policy.find(name).is_ok()",
        "if false",
    ),
    (
        "4.4 63 characters",
        "rules.rs",
        "name.len() <= MAX_PURPOSE_LENGTH",
        "name.len() < MAX_PURPOSE_LENGTH",
    ),
    (
        "4.5 write in read",
        "policy/parse.rs",
        "if !read.contains(&write)",
        "if false",
    ),
    (
        "4.5 order",
        "policy/parse.rs",
        "a < b)",
        "a <= b)",
    ),
    (
        "4.6 minimum",
        "policy/parse.rs",
        "*least <= policy.version",
        "*least < policy.version",
    ),
    (
        "4.7 leading zero",
        "policy/parse.rs",
        "b'1'..=b'9'",
        "b'0'..=b'9'",
    ),
    (
        "5.1 duplicate",
        "envelope/seal.rs",
        "if keys.len() != count",
        "if false",
    ),
    (
        "5.1 signer suite",
        "envelope/seal.rs",
        "(Some(signer), true) if signer.public.suite != suite",
        "(Some(signer), true) if signer.public.suite != suite && false",
    ),
    (
        "5.3 sorting",
        "envelope/seal.rs",
        "    keys.sort_unstable_by_key(|key| key.id);\n",
        "",
    ),
    (
        "5.6 last flag",
        "envelope/seal.rs",
        "as_u64(i - 1), i == count)",
        "as_u64(i - 1), false)",
    ),
    (
        "5.6 empty record",
        "envelope/seal.rs",
        "div_ceil(PIECE_SIZE).max(1)",
        "div_ceil(PIECE_SIZE)",
    ),
    (
        "5 plaintext limit",
        "envelope/seal.rs",
        "as_u64(plaintext.len()) > r.limit",
        "as_u64(plaintext.len()) >= r.limit",
    ),
    (
        "6 context length",
        "suites/signature.rs",
        "        &[length],\n",
        "        &[length + 1],\n",
    ),
    (
        "6 both halves",
        "suites/signature.rs",
        "first.and(second)",
        "first.or(second)",
    ),
    (
        "6 first half only",
        "suites/signature.rs",
        "first.and(second)",
        "{ let _ = second; first }",
    ),
    (
        "7.0 signers for unsigned",
        "envelope/open.rs",
        "if unsigned && !r.trusted.is_empty()",
        "if false && unsigned",
    ),
    (
        "7.1 file limit",
        "envelope/open.rs",
        "as_u64(file.len()) > max_file(r.limit)?",
        "as_u64(file.len()) >= max_file(r.limit)?",
    ),
    (
        "7.2 rising order",
        "format.rs",
        "before.id >= entry.id",
        "before.id > entry.id",
    ),
    (
        "7.2 empty last record",
        "format.rs",
        " || (count > 1 && last == RECORD_OVERHEAD)",
        "",
    ),
    (
        "7.3 purpose",
        "policy.rs",
        "claims.purpose != purpose",
        "claims.purpose != purpose && false",
    ),
    (
        "7.3 policy ID",
        "policy.rs",
        "claims.policy_id != self.id",
        "claims.policy_id != self.id && false",
    ),
    (
        "7.3 suite",
        "policy.rs",
        "!rule.read.contains(&claims.suite)",
        "!rule.read.contains(&claims.suite) && false",
    ),
    (
        "7.3 old version",
        "policy.rs",
        "claims.policy_version < rule.min_version",
        "claims.policy_version < rule.min_version && false",
    ),
    (
        "7.3 later version",
        "policy.rs",
        "claims.policy_version > self.version",
        "claims.policy_version > self.version && false",
    ),
    (
        "7.3 clock",
        "policy.rs",
        "MAX_AHEAD: u64 = 300",
        "MAX_AHEAD: u64 = 301",
    ),
    (
        "7.3 missing signature",
        "policy.rs",
        "rule.signed && !claims.signed",
        "rule.signed && !claims.signed && false",
    ),
    (
        "7.3 unwanted signature",
        "policy.rs",
        "!rule.signed && claims.signed",
        "!rule.signed && claims.signed && false",
    ),
    (
        "7.4 signer suite",
        "envelope/open.rs",
        "key.id == *signer && key.suite == suite",
        "key.id == *signer",
    ),
    (
        "7.4 signature",
        "envelope/open.rs",
        "        check_signature(suite, &f, signer, r.trusted)?;\n",
        "        let _ = check_signature(suite, &f, signer, r.trusted);\n",
    ),
    (
        "7.5 recipient",
        "envelope/open.rs",
        "key.suite == suite && entry.id == key.id",
        "key.suite == suite && (entry.id == key.id || true)",
    ),
    (
        "7.6 tag",
        "envelope/open.rs",
        "if !same(&tag, f.tag)",
        "if !same(&tag, f.tag) && false",
    ),
    (
        "7.6 record place",
        "suites/derive.rs",
        "[a, b, c, d, e, f, g, h, u8::from(last)]",
        "{ let _ = (a, h); [0, b, c, d, e, f, g, 0, u8::from(last)] }",
    ),
    (
        "7.7 failed record",
        "envelope/open.rs",
        "as_u64(i - 1), i == count)\n            .map_err(|_| failed())?;",
        "as_u64(i - 1), i == count)\n            .map_err(|_| failed()).ok();",
    ),
]


def copy_kit(to: Path) -> None:
    names = subprocess.run(
        ["git", "ls-files", "-z", "."], cwd=KIT, check=True, capture_output=True, text=True
    ).stdout
    for name in filter(None, names.split("\0")):
        if (KIT / name).is_file():
            (to / name).parent.mkdir(parents=True, exist_ok=True)
            (to / name).write_bytes((KIT / name).read_bytes())


def run_tests(folder: Path) -> tuple[bool, str]:
    run = subprocess.run(
        ["cargo", "test", "--locked", "--offline", "--quiet"],
        cwd=folder,
        capture_output=True,
        text=True,
        check=False,
    )
    if "could not compile" in run.stderr:
        sys.exit("The change does not compile:\n" + run.stderr[-3000:])
    return run.returncode == 0, run.stdout + run.stderr


def survives(rust: Path, change: tuple[str, str, str, str]) -> bool:
    rule, file, old, new = change
    path = rust / "src" / file
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        sys.exit(f"{rule}: the text is not in src/{file} exactly once")
    path.write_text(text.replace(old, new), encoding="utf-8")
    try:
        return run_tests(rust)[0]
    finally:
        path.write_text(text, encoding="utf-8")


def main() -> int:
    wrong = 0
    with tempfile.TemporaryDirectory() as name:
        first = Path(name) / "0"
        copy_kit(first)
        passed, output = run_tests(first / "rust")
        if not passed:
            sys.exit("The tests fail without any change:\n" + output[-3000:])
        # Each worker has its own copy, with the crates already built.
        workers = max(1, min(6, (os.cpu_count() or 1) // 2))
        free: queue.Queue[Path] = queue.Queue()
        for number in range(1, workers):
            shutil.copytree(first, Path(name) / str(number))
        for number in range(workers):
            free.put(Path(name) / str(number) / "rust")

        def attempt(change: tuple[str, str, str, str]) -> bool:
            folder = free.get()
            try:
                return survives(folder, change)
            finally:
                free.put(folder)

        with ThreadPoolExecutor(workers) as pool:
            for (rule, *_), survived in zip(CHANGES, pool.map(attempt, CHANGES), strict=True):
                wrong += survived != (rule in SAME)
                print("not seen" if survived else "caught  ", rule, SAME.get(rule, ""), flush=True)
    print(f"{len(CHANGES)} changes, {len(CHANGES) - len(SAME)} to catch, {wrong} surprises")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
