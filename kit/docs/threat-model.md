# Threat model

## The attacker

Assume an attacker knows the code and every public key. They can read,
copy, change, reorder, cut and replay every file. They can send you their
own files and keep copies to decrypt later with a quantum computer.

We assume your computer, random generator, clock and cryptographic library
work correctly. We also assume you got the public keys and policy from
the right source.

## What it defends against

| Threat | Defence |
| --- | --- |
| A quantum computer that breaks X25519 or P-384 | Every suite uses ML-KEM. The file key is meant to stay safe as long as ML-KEM holds. |
| A flaw found in ML-KEM | Suites 1 and 2 add a classical exchange, and the file key is meant to stay safe if either one holds. Suite 3 has no such second line. |
| Changed, cut, reordered or mixed records | Each record is bound to its position, to being last or not, and to the whole header. |
| A file that asks for weaker rules | The program supplies the policy. A file can only name a suite, and the policy must allow it. |
| An archive file passed off as a payment file | The purpose is in the header and must match what the caller expects. |
| An untrusted sender | Under `signed=yes` the signer ID selects a verification key supplied by the caller. An unsigned file gives no sender identity. |
| Recipients receiving different content | The reader checks a tag over the entire header and uses that tag to derive the payload key. We intend successful readers to agree on content. |
| Memory and time | Open bounds the input and checks the derived plaintext length before decrypting. Parsing and copying still take memory. Allow room for the input, copies and output. |
| Partial output | Open returns no plaintext until every applicable check passes. Inspection reports unverified fields. |

## What it leaves to you

- **Where keys live.** A secret key file is protected by file permissions and
  nothing else. On POSIX the commands warn when other users can read or change it. Encrypt the disk, or keep the key behind the local service.
- **Where public keys come from.** Encrypting to a key that an attacker gave you
  protects nothing. Both sides run `hfc id FILE` and compare the answer over
  another channel, such as a phone call.
- **Replay and order.** The same file may pass again while the policy and
  trusted keys still allow it. Check a name or sequence number in the content.
- **Policy updates.** The library checks the policy you give it. It does not
  notice that you gave it last year's. Keep policy files where only the right
  people can change them.

## What it cannot do

- **Protect the past after a key is stolen.** A decryption key still works on
  older files correctly encrypted for it. Plan when to retire keys and data.
- **Hide metadata.** Anyone can read the size, purpose, time, policy ID and
  version, recipient IDs and any signer ID.
- **Prove who made an unsigned file.** Anyone with the public key can make one.
- **Stop a dishonest writer** from making a file that some recipients cannot
  open, or from giving a wrong time.
- **Erase secrets from memory.** Go, Python and JavaScript may keep copies
  beyond the program's reach. [Logs and process dumps](secrets.md) can
  contain keys or plaintext.
- **Promise equal timing.** We compare tags with each platform's constant-time
  function and make no claim about timing for the rest or for the libraries underneath.

## The state of the evidence

The format is a draft. The [authors' review](../../REVIEW.md) describes the
checks so far. The hybrid exchanges refer to specific draft revisions.
For combined signatures see [section 6](../SPEC.md#6-signature), including
the fixed-width P-384 encoding used here.

If you can review cryptographic designs, please start with
[what to look at first](reviewers.md).
