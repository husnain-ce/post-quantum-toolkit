# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Each family starts with a §5 file and known plaintext. Offsets follow from
the writer's arguments, never from a reader's verdict. For k changes to n bytes
the work is O(kn) with O(n) live data.
"""

from cases import DEFAULT_LIMIT, MAX_NOW, MAX_NUMBER, STEP0, STEP6, SUITES, Case, success
from drivers import WRITERS
from texts import purpose, rule

# §2, indexed by suite number minus one.
ENC = (1120, 1665, 1568)
TAG = (32, 48, 48)
SIGNATURE = (3373, 4723, 4627)
STRUCTURE = "§7 step 2"
POLICY = "§7 step 3"
TRUST = "§7 step 4"
RECIPIENT = "§7 step 5"
SIZE = "§7 step 2, §9"


def file_cases(rng, seal, cycle=0):
    # Rotate through the record boundaries across writers. Later passes mix
    # in interior lengths, without making selection depend on writer randomness.
    sizes = (0, 1, 65535, 65536, 65537, rng.randint(2, 1024))
    for i, writer in enumerate(WRITERS):
        for s in range(3):
            for signed in (False, True):
                slot = (2 * s + int(signed) + i + cycle) % len(sizes)
                yield from family(rng, seal, writer, s, signed, sizes[slot])
    # Keep the original seeded families unchanged. Exercise a third record
    # once per writer without copying large files through every edit.
    for i, writer in enumerate(WRITERS):
        for s in range(3):
            for signed in (False, True):
                size = 131073 if signed and i == s else 17
                yield from migration(rng, seal, writer, s, signed, size)


def migration(rng, seal, writer, s, signed, size):
    """One intact file, several versions of the caller's policy and trust list."""
    suite, later = SUITES[s], SUITES[(s + 1) % 3]
    prefix = f"s{s + 1}-"
    label = writer + "-" + prefix + ("signed" if signed else "plain") + "-migration-"
    header = f"hfc0 policy\nid {rng.randbytes(32).hex()}\n"
    original = header + "version 3\n" + rule("archive", suite, signed)
    signer = prefix + "signer" if signed else ""
    trust = [signer + "-pub"] if signed else []
    plain = rng.randbytes(size)
    recipients = [prefix + who + "-pub" for who in ("carol", "alice", "bob")]
    file = seal(writer, plain, original, "archive", 1000, recipients, signer)
    expected = success(plain)

    def policy(minimum, read):
        # Both neighbours have similar names. Neither controls this file.
        return (
            header
            + "version 4\n"
            + "\n".join(
                [
                    rule("archive.old", suite, signed),
                    rule("archive", later, signed, minimum, read),
                    rule("archives", later, not signed),
                ]
            )
        )

    all_suites = ",".join(SUITES)
    request = dict(
        op="open",
        file=file,
        policy=policy(2, all_suites),
        purpose="archive",
        key=prefix + "bob",
        signers=trust,
        now=1000,
        limit=size,
    )

    def example(suffix, want, section=POLICY, **changes):
        return Case(label + suffix, section, want, request | changes)

    yield example("current", expected, policy=original)
    yield example("floor", expected, policy=policy(3, all_suites))
    yield example("inside", expected)
    yield example("raised", "not-allowed", policy=policy(4, all_suites))
    yield example("retired", "not-allowed", policy=policy(2, later))
    yield example("other-purpose", "not-allowed", purpose="archive.old")
    if signed:
        others = [prefix + "other-signer-pub", f"s{(s + 1) % 3 + 1}-signer-pub"]
        for i, position in enumerate(("first", "middle", "last")):
            yield example(position, expected, TRUST, signers=others[:i] + trust + others[i:])
        yield example("missing", "not-allowed", TRUST, signers=others)


def family(rng, seal, writer, s, signed, length):
    suite = SUITES[s]
    prefix = f"s{s + 1}-"
    label = writer + "-" + prefix + ("signed-" if signed else "plain-")
    name = purpose(rng, 1 if length <= 1 else rng.choice((2, 63, rng.randint(3, 62))))
    version = 2 if length <= 1 else rng.randint(3, MAX_NUMBER - 1)
    header = f"hfc0 policy\nid {rng.randbytes(32).hex()}\nversion {version}\n"
    policy = header + rule(name, suite, signed, 2)
    now = rng.randint(302, MAX_NOW - 301)
    sign = prefix + "signer"
    trust = [sign + "-pub"] if signed else []
    recipients = [prefix + "alice-pub"]
    if length > 1:
        recipients.append(prefix + "bob-pub")
        rng.shuffle(recipients)
    plain = rng.randbytes(length)
    file = seal(writer, plain, policy, name, now, recipients, sign if signed else "")
    request = dict(
        op="open",
        file=file,
        policy=policy,
        purpose=name,
        key=prefix + "alice",
        signers=trust,
        now=now,
        limit=DEFAULT_LIMIT,
    )
    ok = success(plain)

    def example(suffix, section, want, **changes):
        return Case(label + suffix, section, want, request | changes)

    yield example("base", "§7 step 7", ok)
    yield example("unknown", POLICY, "not-allowed", purpose=name + "a")
    yield example("empty", POLICY, "not-allowed", purpose="")
    yield example("outside", POLICY, "not-allowed", purpose="x" * 64)
    yield example("unicode", POLICY, "not-allowed", purpose=name + "é")
    yield example("other-key", RECIPIENT, "no-key", key=prefix + "carol")
    yield example("other-suite", RECIPIENT, "no-key", key=f"s{(s + 1) % 3 + 1}-alice")
    if len(recipients) > 1:
        yield example("second-recipient", RECIPIENT, ok, key=prefix + "bob")
    if signed:
        wrong = prefix + "other-signer-pub"
        yield example("no-trust", TRUST, "not-allowed", signers=[])
        yield example("wrong-trust", TRUST, "not-allowed", signers=[wrong])
        yield example("last-trusted", TRUST, ok, signers=[wrong, *trust])
        yield example("trust-before-key", TRUST, "not-allowed", signers=[], key=prefix + "carol")
        yield example(
            "signed-as-plain",
            POLICY,
            "not-allowed",
            policy=header + rule(name, suite, False),
            signers=[],
        )
    else:
        keys = [sign + "-pub"]
        yield example("unexpected-trust", STEP0, "bad-argument", signers=keys)
        yield example("trust-before-structure", STEP0, "bad-argument", signers=keys, file=b"")
        yield example(
            "plain-as-signed", POLICY, "not-allowed", policy=header + rule(name, suite, True)
        )
        if length > 1:
            yield example("trust-before-size", STEP0, "bad-argument", signers=keys, limit=1)

    for delta in (299, 300, 301):
        yield example(
            f"ahead-{delta}", POLICY, ok if delta <= 300 else "not-allowed", now=now - delta
        )
    for clock in (0, 1, MAX_NOW, MAX_NOW + 1, MAX_NUMBER):
        if clock < 1 or clock > MAX_NOW:
            yield example(f"clock-{clock}", "§1(4), §7", "bad-argument", now=clock)
        else:
            yield example(
                f"clock-{clock}", POLICY, ok if clock >= now - 300 else "not-allowed", now=clock
            )
    for limit in (length - 1, length, length + 1):
        # Go takes zero as "use the default", so only positive limits compare.
        if limit > 0:
            yield example(
                f"limit-{limit}",
                SIZE,
                "too-large" if length > limit else ok,
                limit=limit,
            )
    yield example("max-limit", SIZE, ok, limit=1 << 32)
    yield example("over-limit", "§9", "bad-argument", limit=(1 << 32) + 1)
    if length > 1:
        yield example("size-before-policy", SIZE, "too-large", purpose="", limit=length - 1)

    flag = 55 + len(name)
    count = flag + 1 + 32 * signed
    entry = count + 2
    stride = ENC[s] + 80
    tag = entry + stride * len(recipients)
    records = tag + TAG[s]
    end = records + length + 28 * max(1, (length + 65535) // 65536)
    if len(file) != end + SIGNATURE[s] * signed:
        raise ValueError(f"{writer} emitted the wrong length for {suite} (§5)")

    def change(at, data):
        return file[:at] + data + file[at + len(data) :]

    def flip(at):
        return change(at, bytes([file[at] ^ 1]))

    for field, at, data in (
        ("magic", 0, b"X"),
        ("format", 3, b"\x01"),
        ("suite", 4, b"\0\x04"),
        ("version", 38, bytes(8)),
        ("time", 46, (MAX_NUMBER + 1).to_bytes(8)),
        ("purpose-length", 54, b"\0"),
        ("purpose-first", 55, b"."),
        ("signed", flag, b"\x02"),
        ("none", count, b"\0\0"),
        ("many", count, b"\0\x41"),
        ("missing", count, b"\0\x40"),
    ):
        yield example("bad-" + field, STRUCTURE, "bad-file", file=change(at, data))
    if len(recipients) == 2:
        first = file[entry : entry + 32]
        second = file[entry + stride : entry + stride + 32]
        yield example("repeat", STRUCTURE, "bad-file", file=change(entry + stride, first))
        swapped = second + file[entry + 32 : entry + stride] + first
        yield example("reversed", STRUCTURE, "bad-file", file=change(entry, swapped))

    yield example("policy-id", POLICY, "not-allowed", file=flip(6))
    yield example("old", POLICY, "not-allowed", file=change(38, (1).to_bytes(8)))
    yield example("future", POLICY, "not-allowed", file=change(38, (version + 1).to_bytes(8)))
    yield example("late", POLICY, "not-allowed", file=change(46, (now + 301).to_bytes(8)))
    if signed:
        yield example("signer-id", TRUST, "not-allowed", file=flip(flag + 1))
        yield example("signature", TRUST, "failed", file=flip(end))
        yield example("signature-before-key", TRUST, "failed", file=flip(end), key=prefix + "carol")
    elif len(recipients) == 1:
        yield example("recipient-id", RECIPIENT, "no-key", file=flip(entry))

    auth = TRUST if signed else "§7 step 6"
    for field, at in (
        ("enc", entry + 32),
        ("wrapped", entry + 32 + ENC[s]),
        ("tag", tag),
        ("nonce", records),
        ("payload", records + 12),
        ("last-tag", end - 1),
    ):
        yield example(field, auth, "failed", file=flip(at))
    if not signed and s == 0 and len(recipients) == 1:
        last = entry + 32 + ENC[s] - 1
        yield example("enc-high-bit", STEP6, "failed", file=change(last, bytes([file[last] | 128])))

    for pos in (3, count + 1, entry + 32 + ENC[s], tag, records + 27):
        yield example(f"cut-{pos}", STRUCTURE, "bad-file", file=file[:pos])
    # §7 step 2 excludes a short final tag and an empty second record.
    for label_end, changed, malformed in (
        ("short", file[:-1], length in (0, 65537)),
        ("extra", file + rng.randbytes(1), length == 65536),
    ):
        yield example(
            label_end,
            STRUCTURE if malformed else auth,
            "bad-file" if malformed else "failed",
            file=changed,
        )
    if length == 0:
        # A bad magic byte exposes the exact point where step 1 preempts step 2.
        cap = 1 + 28 + 131072
        damaged = flip(0).ljust(cap, b"\0")
        yield example("file-limit", STRUCTURE, "bad-file", file=damaged, limit=1)
        yield example("file-over", "§7 step 1, §9", "too-large", file=damaged + b"x", limit=1)
