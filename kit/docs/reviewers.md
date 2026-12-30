# For reviewers

Please discuss design questions in public issues. For a specific security
problem, follow the [private reporting instructions](../../SECURITY.md).

The [format](../SPEC.md) can still change. We would value a second
opinion on these questions.

1. **The hybrid.** Suites 1 and 2 use X-Wing and ML-KEM-1024 with P-384 through
   HPKE. Is SHA3-256 over the listed inputs, without the ML-KEM ciphertext,
   what you would accept for files that must last decades?
2. **Header, tag and payload key** (section 5). `M = HMAC(header key, H)`, and
   the payload key is derived from the file key and `M`. Is anything about the
   file left uncommitted?
3. **Random nonces.** At most 65536 records use one key. We chose random 96-bit
   nonces over a counter because of the interfaces the libraries offer. The
   position and the last-record flag are associated data.
4. **The signature** (section 6). It covers the whole body, through SHA-512. It
   is checked before Open unwraps the file key. The ECDSA half uses a
   fixed-width encoding with a low `s`.
5. **Order of checks** (section 7). Does any error, or its timing, tell an
   attacker something useful?
6. **Recipient IDs.** They link files made for one key. We kept them so that a
   reader finds its entry without trying each one. Is that the right trade?
7. **The policy** (section 4). It is a plain file that the program supplies.
   Signed distribution and protection against an old policy are not in this
   version. Should the format reserve anything for them?

A review that finds nothing is useful too, if it says what was looked at.
