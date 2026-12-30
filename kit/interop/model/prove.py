# SPDX-License-Identifier: Apache-2.0 OR MIT
# Check each row against independent obligations and each edge against its
# endpoints. The map holds N distinct rows, O(N) space and O(N + edges) time.
from collections import Counter, defaultdict

from facts import BITS, ORIGINS, Facts, rows
from model import decide


def failures(f):
    # Evaluate all applicable obligations, even those hidden by an earlier one.
    # The number gives precedence independently of the order of this table.
    checks = [
        (30, "not-allowed", f.wants is None),
        (10, "too-large", not f.wire_ok),
        (0, "bad-argument", f.named and f.wants is False),
        (20, "bad-file", not f.structure),
    ]
    if f.structure:
        checks.extend(
            [
                (
                    60,
                    "failed",
                    f.unwrap is False
                    or f.tag is False
                    or (f.tag and f.records != f.header),
                ),
                (50, "no-key", not (f.key_suite and f.entry)),
                (41, "failed", f.signature is False),
                (40, "not-allowed", f.trusted is False),
                (
                    30,
                    "not-allowed",
                    not all(
                        (
                            f.same_name,
                            f.same_id,
                            f.allowed,
                            f.version == 0,
                            f.clock in (-1, 0),
                            f.signed == f.wants,
                        )
                    ),
                ),
                (21, "too-large", not f.plain_ok),
            ]
        )
    return [(step, error) for step, error, fails in checks if fails]


def worse(f):
    # Order by compliance, not by bit value. Removing an unwanted trust
    # list would fix step 0, so it is never a degradation for signed=no.
    if f.wants is not None:
        yield f._replace(wants=None, allowed=None, version=None)
    if f.wants is False and not f.named:
        yield f._replace(named=True, trusted=False if f.signed else None)
    if not f.structure:
        if f.wire_ok:
            yield f._replace(wire_ok=False)
        return
    yield Facts(f.wants, f.named, f.wire_ok, False)
    if f.plain_ok:
        yield f._replace(plain_ok=False)
    elif f.wire_ok:
        yield f._replace(wire_ok=False)
    for field in ("same_name", "same_id", "allowed", "signature"):
        if getattr(f, field):
            yield f._replace(**{field: False})
    if f.version == 0:
        for band in (-1, 1):
            yield f._replace(version=band)
    if f.clock < 1:
        yield f._replace(clock=1)
    if f.wants == f.signed:
        yield f._replace(wants=not f.signed)
        if f.signed:
            yield f._replace(signed=False, trusted=None, signature=None)
        else:
            for trust in BITS if f.named else (False,):
                for valid in BITS:
                    yield f._replace(signed=True, trusted=trust, signature=valid)
    if f.trusted:
        yield f._replace(trusted=False)
    if f.named and f.wants is not False:
        yield f._replace(named=False, trusted=False if f.signed else None)
    if f.key_suite:
        yield f._replace(
            key_suite=False, entry=None, unwrap=None, tag=None, records=None
        )
    if f.entry:
        yield f._replace(entry=False, unwrap=None, tag=None, records=None)
    if f.unwrap:
        yield f._replace(unwrap=False, tag=None, records=None)
    if f.tag:
        yield f._replace(tag=False, records=None)
    if f.records == f.header:
        for origin in (*ORIGINS, "damaged"):
            if origin != f.header:
                yield f._replace(records=origin)


def require(condition, *detail):
    if not condition:
        raise AssertionError(detail)


def prove():
    results = {}
    seen = Counter()
    secret = defaultdict(set)
    for f in rows():
        require(f not in results, "duplicate", f)
        answer = results[f] = decide(f)
        faults = failures(f)
        step, expected = min(faults, default=(70, (f.header, f.header)))
        seen[step] += 1
        require(answer == expected, "first error or result", f, expected, answer)
        if isinstance(answer, tuple):
            require(not faults and f.tag and f.entry and f.unwrap, "unchecked", f)
            require(not f.wants or f.signed, "unsigned", f)
            require(f.records == answer[0] == answer[1] == f.header, "origin", f)
        if step == 60:
            # Erase every secret result. The remaining public facts must
            # predict exactly one refusal, even across different causes.
            public = f._replace(unwrap=None, tag=None, records=None)
            secret[public].add((f.unwrap, f.tag, f.records, answer))

    # The disjoint products have 12 malformed rows, then three sizes, two
    # origins, eight signing cases, seven key paths and 13 policy cases.
    require(len(results) == 12 + 3 * 2 * 8 * 7 * 13 * 2 * 2 * 3, "row count")
    require(set(seen) == {0, 10, 20, 21, 30, 40, 41, 50, 60, 70}, seen)
    # Every group must include all four causes, even with a good signature.
    require(len(secret) == seen[70] == 8, "secret contexts", seen)
    for public, observations in secret.items():
        other = "B" if public.header == "A" else "A"
        require(
            observations
            == {
                (False, None, None, "failed"),
                (True, False, None, "failed"),
                (True, True, "damaged", "failed"),
                (True, True, other, "failed"),
            },
            public,
            observations,
        )
    edges = 0
    for f, answer in results.items():
        for other in worse(f):
            changed = results[other]  # Also checks that the edge is reachable.
            require(isinstance(answer, tuple) or isinstance(changed, str), f, other)
            edges += 1
    print(
        f"model: {len(results)} rows, {edges} degradations, {seen[70]} successes, "
        f"{len(secret)} public contexts with secret failures"
    )
    return results


if __name__ == "__main__":
    prove()
