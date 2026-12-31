<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# For security teams

This page is for a CISO, or for whoever reviews tools for one. It covers
[hybrid-file-crypto](../kit/README.md). For the test lab, read
[what pqplay opens on your computer](../pqplay/SECURITY.md).

## The short answer

| Question | Answer |
| --- | --- |
| May we protect production data with it today? | Not as the only protection. The format is a draft and no outside cryptographer has reviewed it |
| What is it good for now? | A pilot with copies of data, an internal review, learning, and testing your own reader of the format |
| Is it certified? | No. We claim no FIPS 140 validation and no other approval |
| Has it been audited? | No outside firm has looked at it. We publish [our own review](../REVIEW.md), with what it missed |
| Does it send anything anywhere? | No. The library opens no network connection. The optional service listens on a local Unix socket only |
| Who do we call? | Nobody is on call. Report a problem [in private](../SECURITY.md). Only the newest version gets fixes |

## Not the right tool if

- you need a validated cryptographic module or a supported product
- other organisations must open the files with software they already have. Use OpenPGP with
  [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html)
- you want to hide who can open a file. Our files show the ID of every recipient
- keys must stay in an HSM or a smartcard. Ours are files
- one file is larger than the memory you can give it

## What it protects

| Attack | What stops it | Where to check |
| --- | --- | --- |
| A file copied today, opened later with a quantum computer | ML-KEM in every suite | [Section 2](../kit/SPEC.md#2-suites) |
| A flaw found in ML-KEM | X25519 or P-384 beside it, in the two hybrid suites | [Threat model](../kit/docs/threat-model.md) |
| A file changed, cut or joined from two others | Every byte is checked before any content is returned | [Section 7](../kit/SPEC.md#7-reading-a-file) |
| A file that asks for weaker rules | Your program supplies the policy. The file cannot | [Section 4](../kit/SPEC.md#4-policy) |
| Somebody pretending to be the sender | A signature, **if the policy requires one** | [Section 6](../kit/SPEC.md#6-signature) |

It does not protect you from a stolen key, a swapped public key, an old file sent twice or a
compromised computer. The [threat model](../kit/docs/threat-model.md) says what remains your work.

## Algorithms and standards

Every suite uses ML-KEM from FIPS 203, ML-DSA from FIPS 204 and AES-256-GCM. We wrote none
of these. They come from Go's standard library, from OpenSSL, and from Node or Bun.

- **FIPS 140.** Whether the module under your build is validated depends on your copy of Go,
  OpenSSL or Node. Ask its supplier. Using approved algorithms does not make a program validated.
- **CNSA 2.0.** `pure-1024` uses ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384. Those names are on
  the CNSA 2.0 list. That is a statement about names and not an approval. Key IDs and the
  typing check in a key file use SHA-256, so have your own reviewer decide.
- **Drafts.** The combined key exchanges follow [named draft revisions](../kit/SPEC.md#10-references).
  They may still change before they become standards.

## Look after the keys

**A lost key means lost files.** There is no master key and we cannot recover anything. Decide
before the first real file:

1. **Seal to two keys.** Make a second key pair for recovery, and give both public keys each time.
   Keep the recovery key offline.

   ```sh
   hfc keygen encryption --suite hybrid-x25519 --out team
   hfc keygen encryption --suite hybrid-x25519 --out recovery
   hfc policy --purpose archive --suite hybrid-x25519 --out policy.txt
   hfc seal --policy policy.txt --purpose archive --to team.pub --to recovery.pub --in report.txt --out report.hfc
   ```

2. **Try the recovery key** on a real file, once now and then every year.

   ```sh
   hfc open --policy policy.txt --purpose archive --key recovery --in report.hfc --out check.txt
   ```

3. **Back up the policy too.** A file opens only with the policy that has the same ID.
4. **Encrypt the disk** that holds a key. A key file has no passphrase. File permissions are its only guard.
5. **Compare IDs** before you use somebody's public key. Each side runs `hfc id FILE` and reads the
   answer to the other over the phone.

## If a key is stolen

Whoever has the key can open every file made for it, also old copies. Encrypting again does not
take those back.

1. Stop using the public key everywhere, and give out a new one.
2. Find what the thief can read. In the output of [`hfc census`](../kit/docs/census.md), `exposed_by` lists the
   files for each key.
3. Treat that content as known to somebody else.
4. If it was a signing key, remove its public half from every list of trusted signers. A time
   in a file proves nothing, because the thief can write any time.
5. Encrypt the files again for the new key. [`hfc plan`](../kit/docs/census.md) spreads the work over several nights, and
   [the rotation example](../kit/examples/rotation/README.md) can be stopped at any moment without losing a file.
6. Delete the old copies, also in backups, before you call the old key retired.

For a key that is only old, use steps 1, 5 and 6.

## The evidence, and how to repeat it

| Claim | Evidence | Run it |
| --- | --- | --- |
| The languages agree about every file | [531 shared cases](../kit/vectors/README.md), and files exchanged in every direction | `make -C kit check` |
| They also agree about broken files | [Five readers](../kit/interop/model/README.md) on 52,428 combinations | `make -C kit reader agree model` |
| The cryptography underneath survives known attacks | [3,650 public cases](../kit/interop/wycheproof/README.md) from Project Wycheproof | `make -C kit wycheproof` |
| Each rule has a test | [One table](../kit/docs/rules-and-tests.md) from rule to test | See its first section |

These checks also run [on every change](../.github/workflows/check.yml). They show that the code does what the
text says. They cannot show that the design is sound. That needs a cryptographer who is not us.
[This page](../kit/docs/reviewers.md) tells them where to start.

## Questions for your own review

- Who holds the recovery key, and when was it last tried?
- Who may change the policy file?
- Which purposes require a signature, and who decided that?
- Where could a log, a crash report or a backup hold [content or keys](../kit/docs/secrets.md)?
- How will you hear of a new version? Watch the repository for releases.
