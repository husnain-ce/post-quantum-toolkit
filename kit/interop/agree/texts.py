# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Start with a legal production, then edit one or two fields. The answer is
known from the edit. Only a bounded number of texts are live, so generation
takes linear space in the longest text and time linear in all emitted bytes.
"""

import base64
import hashlib
import re
import string

from cases import MAX_NUMBER, SUITES, Case

FIRST = string.ascii_lowercase + string.digits
ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"


def purpose(rng, n):
    return rng.choice(FIRST) + "".join(rng.choices(FIRST + "._-", k=n - 1))


def rule(name, write, signed, minimum=1, read=None):
    return (
        f"purpose {name} write={write} read={read or write} "
        f"signed={'yes' if signed else 'no'} min-version={minimum}"
    )


def policy_cases(rng):
    suite = rng.choice(SUITES)
    name = purpose(rng, rng.randint(2, 62))
    identity = rng.randbytes(32).hex()
    version = rng.randint(2, MAX_NUMBER - 1)
    header = f"hfc0 policy\nid {identity}\nversion {version}\n"
    line = rule(name, suite, rng.choice([True, False]), read=",".join(SUITES))
    text = header + line

    def example(label, value, valid=False, clause=2):
        return Case(
            "policy-" + label,
            f"§4({clause})",
            "ok" if valid else "bad-policy",
            dict(op="policy", text=value),
        )

    yield example("base", text, True)
    yield example("lf", text + "\n", True, 1)
    yield example("comments", "# 水\n\n" + text + "\n# é\u2028x", True, 1)
    yield example("crlf", text.replace("\n", "\r\n", 1), clause=1)
    yield example("cr-comment", "# x\r\n" + text, clause=1)
    yield example("indent", text + "\n # comment", clause=2)
    for size in (65535, 65536, 65537):
        suffix = "\n#é"
        padding = size - len((text + suffix).encode())
        yield example(f"bytes-{size}", text + suffix + "a" * padding, size <= 65536, 1)

    for label, space in (("double", "  "), ("tab", "\t"), ("nbsp", "\u00a0"), ("none", "")):
        pos = rng.choice([i for i, c in enumerate(text) if c == " "])
        yield example(label, text[:pos] + space + text[pos + 1 :])
    yield example("trailing", text + " ")
    yield example("order", f"hfc0 policy\nversion {version}\nid {identity}\n" + line)
    yield example("repeat-id", header + f"id {identity}\n" + line)
    yield example("id-case", header.replace(identity, "A" + identity[1:]) + line)
    yield example("short-id", header.replace(identity, identity[1:]) + line)
    fields = line.split()
    fields[2], fields[3] = fields[3], fields[2]
    yield example("field-order", header + " ".join(fields))
    yield example("no-purpose", header)
    yield example("twice", text + "\n" + line, clause=4)
    yield example("same-name", text + "\n" + rule(name, suite, True, 2), clause=4)
    many = header + "\n".join(rule(str(i), suite, False) for i in range(256))
    yield example("256", many, True)
    yield example("257", many + "\n" + rule("256", suite, False))
    for length in (1, 63, 64):
        value = header + rule(purpose(rng, length), suite, False)
        yield example(f"name-{length}", value, length <= 63, 4)
    for label, bad in (
        ("first", "." + name),
        ("unicode", name + "é"),
        ("upper", "A"),
        ("empty", ""),
        ("break", name + "\u2028"),
    ):
        yield example(label, header + rule(bad, suite, True), clause=4)
    other = rng.choice([s for s in SUITES if s != suite])
    for label, read in (
        ("repeat", f"{suite},{suite}"),
        ("reversed", ",".join(SUITES[::-1])),
        ("omitted", other),
        ("end", suite + ","),
        ("unknown", "x"),
    ):
        yield example("read-" + label, header + rule(name, suite, True, read=read), clause=5)
    yield example("signed", text.replace("signed=", "signed=Y"), clause=6)
    for label, number, valid in (
        ("zero", 0, False),
        ("one", 1, True),
        ("max", MAX_NUMBER, True),
        ("over", MAX_NUMBER + 1, False),
        ("plus", "+1", False),
        ("leading", "01", False),
        ("digits", "9" * 5000, False),
        ("nonascii", "٣", False),
    ):
        value = header.replace(str(version) + "\n", str(number) + "\n") + line
        case = example("version-" + label, value, valid, 7)
        if isinstance(number, int):
            case = Case(case.name, "§1(4), §4(3)", case.want, case.request)
        yield case
    for minimum in (0, version, version + 1):
        yield example(
            "min-" + str(minimum), header + rule(name, suite, False, minimum), minimum == version, 6
        )


def encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def checked(prefix, raw):
    return prefix + encode(raw + hashlib.sha256(prefix.encode() + raw).digest()[:4])


def key_cases(rng, vectors):
    # The first ordinary key for each kind and suite has a known public half
    # and ID. No seed expansion or public key arithmetic belongs in this test.
    kinds = ("public-encryption", "secret-decryption", "public-verification", "secret-signing")
    ordinary = {v["id"]: v for v in vectors["key_cases"] if v["valid"]}
    for v in (ordinary[f"s{i}-{kind}"] for i in range(1, 4) for kind in kinds):
        key = v["text"]
        prefix, data = key.rsplit(".", 1)
        prefix += "."
        raw = base64.urlsafe_b64decode(data + "==")
        name = "key-" + v["id"] + "-"
        good = f"ok {v['kind']} {v['suite']} {v['key_id']}"
        public = v.get("public", "")

        def example(label, value, valid=False, name=name, good=good, public=public):
            return Case(
                name + label,
                "§3.4",
                good if valid else "bad-key",
                dict(op="key", text=value, public=public if valid else ""),
            )

        yield example("base", key, True)
        ending = rng.choice(["\n", "\r\n"])
        yield example("comment", f"# é{rng.randrange(10000)}{ending}{ending}{key}{ending}", True)
        yield example("duplicate", key + "\n" + key)
        yield example("cr", key + "\r")
        yield example("space", key + " ")
        yield example("kind", checked(prefix.replace(v["kind"], "public-signing"), raw[:-4]))
        yield example("suite", checked(prefix.replace(v["suite"], "hybrid"), raw[:-4]))
        other = "public-encryption" if v["kind"] != "public-encryption" else "secret-signing"
        yield example("wrong-kind-length", checked(prefix.replace(v["kind"], other), raw[:-4]))
        # Suite 3 has different seed lengths from 1 and 2 for both kinds of secret.
        suite = SUITES[0] if v["suite"] == SUITES[2] else SUITES[2]
        yield example("wrong-suite-length", checked(prefix.replace(v["suite"], suite), raw[:-4]))
        yield example("short", checked(prefix, raw[:-5]))
        yield example("long", checked(prefix, raw[:-4] + rng.randbytes(1)))
        yield example("check", prefix + encode(raw[:-1] + bytes([raw[-1] ^ 1])))
        yield example("padding", key + "=")
        pos = rng.randrange(len(data))
        yield example("alphabet", prefix + data[:pos] + rng.choice("+/é") + data[pos + 1 :])
        if len(data) % 4:
            # Set an unused low bit without changing the decoded key or check.
            yield example("bits", key[:-1] + ALPHABET[ALPHABET.index(key[-1]) | 1])


def valid_policy(text):
    """Only for shrinking. A deletion can turn an invalid policy into a valid one."""
    if len(text.encode()) > 65536 or "\r" in text:
        return False
    lines = [s for s in text.split("\n") if s and not s.startswith("#")]
    if not 4 <= len(lines) <= 259 or lines[0] != "hfc0 policy":
        return False
    if not re.fullmatch(r"id [0-9a-f]{64}", lines[1]):
        return False
    match = re.fullmatch(r"version ([1-9][0-9]{0,15})", lines[2])
    if not match or int(match[1]) > MAX_NUMBER:
        return False
    names = set()
    for line in lines[3:]:
        fields = re.fullmatch(
            r"purpose ([a-z0-9][a-z0-9._-]{0,62}) write=(\S+) read=(\S+) "
            r"signed=(yes|no) min-version=([1-9][0-9]{0,15})",
            line,
        )
        if not fields or fields[1] in names or int(fields[5]) > int(match[1]):
            return False
        names.add(fields[1])
        read = fields[3].split(",")
        if fields[2] not in read or read != [s for s in SUITES if s in read]:
            return False
    return True
