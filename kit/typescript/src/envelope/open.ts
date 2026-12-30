// SPDX-License-Identifier: Apache-2.0 OR MIT
import { PIECE_LENGTH, associatedData, fileLimit, pieceCount, recordAt } from "../format/index.ts";
import type { Header, ParsedFile } from "../format/index.ts";
import { DecryptionKey, VerificationKey, unwrapFileKey, verifyBody } from "../keys/index.ts";
import type { Policy } from "../policy/index.ts";
import { copyOf, toHex } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { HybridFileError, UnsupportedRuntimeError } from "../shared/errors.ts";
import { aeadOpen, equalInConstantTime } from "../suites/index.ts";
import type { Suite } from "../suites/index.ts";
import { badArgument, readOptions, requireBytes, requireListOf, requireRule, tooLarge } from "./arguments.ts";
import type { FileOptions } from "./arguments.ts";
import { SIGNATURE_CONTEXT, deriveFileKeys, recipientInfo } from "./file-keys.ts";
import { describe, readStructure } from "./info.ts";
import type { VerifiedHeader } from "./info.ts";

export interface OpenOptions extends FileOptions {
  readonly key: DecryptionKey;
  /**
   * The signers you accept for this purpose. A signed file needs one of them. Leave
   * this out if the policy says `signed=no`, because no signature is checked then.
   */
  readonly trustedSigners?: readonly VerificationKey[] | undefined;
}

export interface OpenedFile {
  /** Read explicitly. JSON and object spread omit this non-enumerable field. */
  readonly plaintext: Bytes;
  readonly header: VerifiedHeader;
}

/** How far a writer's clock may be ahead of ours, in seconds. */
const CLOCK_TOLERANCE = 300;

/** Checks everything about a file and only then returns its content. */
export async function open(file: Uint8Array, options: OpenOptions): Promise<OpenedFile> {
  requireBytes(file, "file");
  const { policy, purpose, now, limit } = readOptions(options);
  const { key, trustedSigners = [] } = options;
  if (!(key instanceof DecryptionKey)) throw badArgument("The key must be a DecryptionKey.");
  const trusted = requireListOf(trustedSigners, VerificationKey, "trusted signers");

  // The order below is that of section 7 of the specification, from step 0.
  if (policy.rule(purpose)?.signed === false && trusted.length > 0) {
    throw badArgument(
      "The policy says files for this purpose are not signed, so no signature would be checked. Leave out the trusted signers.",
    );
  }
  if (file.length > fileLimit(limit)) throw tooLarge(limit);
  const parsed = readStructure(copyOf(file), limit);
  checkPolicy(parsed.header, parsed.suite, policy, purpose, now);
  await checkSignature(parsed, trusted);
  const plaintext = await decrypt(parsed, key);
  const header = { verified: true, ...describe(parsed.header, parsed.suite) } as const;
  // console.table reads enumerable getters. console.dir can ignore custom
  // inspectors, so keep the bytes behind a non-enumerable getter too.
  const result = { get plaintext() { return plaintext; }, header };
  return Object.defineProperties(result, {
    plaintext: { enumerable: false },
    [Symbol.for("nodejs.util.inspect.custom")]: { value: () => ({ header }) },
  });
}

function checkPolicy(header: Header, suite: Suite, policy: Policy, purpose: string, now: number): void {
  const refuse = (reason: string) => new HybridFileError("not-allowed", reason);
  const rule = requireRule(policy, purpose);
  if (header.purpose !== purpose) throw refuse("The file was made for another purpose.");
  if (toHex(header.policyId) !== policy.id) throw refuse("The file was made under another policy.");
  if (!rule.read.includes(suite.name)) throw refuse("The policy does not allow reading this suite for this purpose.");
  if (header.policyVersion < rule.minVersion) throw refuse("The file was made under a version of the policy that is too old.");
  if (header.policyVersion > policy.version) {
    throw refuse("The file was made under a newer version of the policy. Update your copy of the policy.");
  }
  if (header.time - now > CLOCK_TOLERANCE) throw refuse("The file says it was made in the future. Check the clock.");
  if (rule.signed && header.signerId === undefined) throw refuse("The policy wants a signed file, and this one is not signed.");
  // Opening it would let the caller think that the signature had been checked.
  if (!rule.signed && header.signerId !== undefined) throw refuse("The policy wants an unsigned file, and this one is signed.");
}

async function checkSignature(parsed: ParsedFile & { suite: Suite }, trusted: readonly VerificationKey[]): Promise<void> {
  const { header, signature, suite, body } = parsed;
  if (header.signerId === undefined || signature === undefined) return;
  const signerId = toHex(header.signerId);
  const signer = trusted.find((candidate) => candidate.suite === suite.name && candidate.id === signerId);
  if (signer === undefined) throw new HybridFileError("not-allowed", "The file is signed by someone who is not in your list of trusted signers.");
  if (!(await orFailed(() => verifyBody(signer, SIGNATURE_CONTEXT, body, signature)))) throw failed();
}

async function decrypt(parsed: ParsedFile & { suite: Suite }, key: DecryptionKey): Promise<Bytes> {
  const { header, suite } = parsed;
  const entry = header.entries.find(({ recipientId }) => toHex(recipientId) === key.id);
  if (entry === undefined || key.suite !== suite.name) {
    throw new HybridFileError("no-key", "The file was not made for this decryption key.");
  }
  return orFailed(async () => {
    const info = recipientInfo(suite, entry.recipientId);
    const fileKey = await unwrapFileKey(key, info, entry.enc, entry.wrapped);
    const { tag, payloadKey } = deriveFileKeys(suite, fileKey, parsed.headerBytes);
    if (!equalInConstantTime(tag, parsed.tag)) throw failed();
    return openRecords(parsed, payloadKey);
  });
}

function openRecords({ records, plaintextLength }: ParsedFile, payloadKey: Bytes): Bytes {
  const plaintext = new Uint8Array(plaintextLength);
  const pieces = pieceCount(plaintextLength);
  for (let index = 0; index < pieces; index++) {
    const { nonce, sealed } = recordAt(records, index);
    const data = associatedData(index, index === pieces - 1);
    plaintext.set(aeadOpen(payloadKey, nonce, data, sealed), index * PIECE_LENGTH);
  }
  return plaintext;
}

function failed(): HybridFileError {
  return new HybridFileError("failed", "The file could not be opened. It was changed after it was made, or it is damaged.");
}

/** Gives every cryptographic failure the same words, so that none says which step it was. */
async function orFailed<T>(step: () => Promise<T>): Promise<T> {
  try {
    return await step();
  } catch (error) {
    throw error instanceof UnsupportedRuntimeError ? error : failed();
  }
}
