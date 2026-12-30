// SPDX-License-Identifier: Apache-2.0 OR MIT
import {
  MAX_RECIPIENTS,
  NONCE_LENGTH,
  PIECE_LENGTH,
  RECORD_OVERHEAD,
  associatedData,
  encodeHeader,
  pieceCount,
} from "../format/index.ts";
import { EncryptionKey, SigningKey, signBody, wrapFileKey } from "../keys/index.ts";
import type { PurposeRule } from "../policy/index.ts";
import { copyOf } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { HybridFileError, UnsupportedRuntimeError } from "../shared/errors.ts";
import { aeadSeal, randomBytes, requireSuite } from "../suites/index.ts";
import type { Suite } from "../suites/index.ts";
import { badArgument, readOptions, requireBytes, requireListOf, requireRule, tooLarge } from "./arguments.ts";
import type { FileOptions } from "./arguments.ts";
import { FILE_KEY_LENGTH, SIGNATURE_CONTEXT, deriveFileKeys, recipientInfo } from "./file-keys.ts";

export interface SealOptions extends FileOptions {
  /** 1 to 64 keys. Each of them can open the file. */
  readonly recipients: readonly EncryptionKey[];
  /** Needed if the policy says `signed=yes` for this purpose, and refused otherwise. */
  readonly signingKey?: SigningKey | undefined;
}

/** Encrypts `plaintext` for the recipients, and signs it if the policy says so. */
export async function seal(plaintext: Uint8Array, options: SealOptions): Promise<Bytes> {
  // Everything the caller could change later is checked and copied before the
  // first await. After that, this call shares nothing with any other.
  requireBytes(plaintext, "plaintext");
  const { policy, purpose, now: time, limit } = readOptions(options);
  const { recipients, signingKey } = options;
  if (!Array.isArray(recipients) || recipients.length < 1 || recipients.length > MAX_RECIPIENTS) {
    throw badArgument(`A file needs 1 to ${MAX_RECIPIENTS} recipients.`);
  }
  const keys = requireListOf(recipients, EncryptionKey, "recipients");
  if (signingKey !== undefined && !(signingKey instanceof SigningKey)) throw badArgument("The signing key must be a SigningKey.");
  const rule = requireRule(policy, purpose);
  const suite = requireSuite(rule.write);
  const ordered = sortedRecipients(keys, rule);
  checkSigningKey(signingKey, rule);
  if (plaintext.length > limit) throw tooLarge(limit);
  const content = copyOf(plaintext);

  try {
    const fileKey = randomBytes(FILE_KEY_LENGTH);
    const entries = await Promise.all(ordered.map(async (key) => {
      const recipientId = Buffer.from(key.id, "hex");
      return { recipientId, ...(await wrapFileKey(key, recipientInfo(suite, recipientId), fileKey)) };
    }));
    const header = encodeHeader({
      suite: suite.number,
      policyId: Buffer.from(policy.id, "hex"),
      policyVersion: policy.version,
      time,
      purpose,
      signerId: signingKey && Buffer.from(signingKey.id, "hex"),
      entries,
    });
    return await assemble(suite, header, fileKey, content, signingKey);
  } catch (error) {
    if (error instanceof UnsupportedRuntimeError) throw error;
    throw new HybridFileError("failed", "The file could not be made. A recipient's key may be unusable.");
  }
}

// Equal IDs become neighbours in O(n log n) time and O(n) space, including the caller's snapshot.
function sortedRecipients(keys: EncryptionKey[], rule: PurposeRule): EncryptionKey[] {
  if (keys.some((key) => key.suite !== rule.write)) {
    throw badArgument(`Every recipient's key must be of the suite ${rule.write}, which the policy sets for this purpose.`);
  }
  // Fixed length lowercase hex sorts in byte order.
  keys.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  if (keys.some((key, i) => key.id === keys[i - 1]?.id)) throw badArgument("The same recipient is in the list twice.");
  return keys;
}

function checkSigningKey(key: SigningKey | undefined, rule: PurposeRule): void {
  if (rule.signed && key === undefined) throw badArgument("The policy wants files for this purpose signed. Give a signing key.");
  if (!rule.signed && key !== undefined) {
    throw badArgument("The policy says files for this purpose are not signed. Leave out the signing key.");
  }
  if (key !== undefined && key.suite !== rule.write) {
    throw badArgument(`The signing key must be of the suite ${rule.write}, which the policy sets for this purpose.`);
  }
}

/** Header, tag, records and signature, written into one buffer of the final size. */
async function assemble(
  suite: Suite,
  header: Bytes,
  fileKey: Bytes,
  content: Bytes,
  signingKey: SigningKey | undefined,
): Promise<Bytes> {
  const { tag, payloadKey } = deriveFileKeys(suite, fileKey, header);
  const pieces = pieceCount(content.length);
  const bodyLength = header.length + tag.length + content.length + pieces * RECORD_OVERHEAD;
  const file = new Uint8Array(bodyLength + (signingKey === undefined ? 0 : suite.sizes.signature));
  file.set(header);
  file.set(tag, header.length);

  let at = header.length + tag.length;
  for (let index = 0; index < pieces; index++) {
    const piece = content.subarray(index * PIECE_LENGTH, (index + 1) * PIECE_LENGTH);
    const nonce = randomBytes(NONCE_LENGTH);
    const data = associatedData(index, index === pieces - 1);
    file.set(nonce, at);
    file.set(aeadSeal(payloadKey, nonce, data, piece), at + NONCE_LENGTH);
    at += piece.length + RECORD_OVERHEAD;
  }
  if (signingKey !== undefined) {
    file.set(await signBody(signingKey, SIGNATURE_CONTEXT, file.subarray(0, bodyLength)), bodyLength);
  }
  return file;
}
