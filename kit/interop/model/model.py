# SPDX-License-Identifier: Apache-2.0 OR MIT
# The first failed gate ends the read. Time and space are constant.
def decide(f):
    if f.wants is False and f.named:
        return "bad-argument"
    if not f.wire_ok:
        return "too-large"
    if not f.structure:
        return "bad-file"
    if not f.plain_ok:
        return "too-large"
    if (
        f.wants is None
        or not f.same_name
        or not f.same_id
        or not f.allowed
        or f.version != 0
        or f.clock > 0
        or f.signed != f.wants
    ):
        return "not-allowed"
    if f.signed and not (f.named and f.trusted):
        return "not-allowed"
    if f.signed and not f.signature:
        return "failed"
    if not f.key_suite or not f.entry:
        return "no-key"
    if not f.unwrap or not f.tag or f.records != f.header:
        return "failed"
    return f.records, f.header
