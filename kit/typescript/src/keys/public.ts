// SPDX-License-Identifier: Apache-2.0 OR MIT
import { VERSION_TEXT, toHex, u16, utf8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { sha256 } from "../suites/index.ts";
import type { Suite, SuiteName } from "../suites/index.ts";
import { badKey, encodeKey } from "./text.ts";

export let wrapFileKey: (key: EncryptionKey, info: Bytes, fileKey: Bytes) => Promise<{ enc: Bytes; wrapped: Bytes }>;
export let verifyBody: (key: VerificationKey, context: Bytes, body: Uint8Array, signature: Uint8Array) => Promise<boolean>;

/** The public key of a recipient. Give it to everyone who writes files for you. */
export class EncryptionKey {
  readonly suite: SuiteName;
  /** The recipient ID, 64 hex digits. It is public and the same in every file. */
  readonly id: string;
  readonly #suite: Suite;
  readonly #bytes: Bytes;

  private constructor(suite: Suite, bytes: Bytes) {
    this.suite = suite.name;
    this.id = keyId(" recipient", suite, bytes);
    this.#suite = suite;
    this.#bytes = bytes;
    Object.freeze(this);
  }

  static {
    // Functions of this module, and not methods, so that users never see them.
    wrapFileKey = (key, info, fileKey) => key.#suite.wrap(key.#bytes, info, fileKey);
  }

  /** @internal */
  static async from(suite: Suite, bytes: Bytes): Promise<EncryptionKey> {
    if (!(await suite.encryptionKeys.isPublic(bytes))) throw badKey("it is not an encryption key of its suite");
    return new EncryptionKey(suite, bytes);
  }

  /** The key as text, for a file or a message. */
  toString(): string {
    return encodeKey("public-encryption", this.#suite, this.#bytes);
  }

  toJSON(): string {
    return this.toString();
  }
}

/** The public key of a signer. Readers list the ones they trust. */
export class VerificationKey {
  readonly suite: SuiteName;
  /** The signer ID, 64 hex digits. */
  readonly id: string;
  readonly #suite: Suite;
  readonly #bytes: Bytes;

  private constructor(suite: Suite, bytes: Bytes) {
    this.suite = suite.name;
    this.id = keyId(" signer", suite, bytes);
    this.#suite = suite;
    this.#bytes = bytes;
    Object.freeze(this);
  }

  static {
    verifyBody = (key, context, body, signature) => key.#suite.verify(key.#bytes, context, body, signature);
  }

  /** @internal */
  static async from(suite: Suite, bytes: Bytes): Promise<VerificationKey> {
    if (!(await suite.signingKeys.isPublic(bytes))) throw badKey("it is not a verification key of its suite");
    return new VerificationKey(suite, bytes);
  }

  /** The key as text, for a file or a message. */
  toString(): string {
    return encodeKey("public-verification", this.#suite, this.#bytes);
  }

  toJSON(): string {
    return this.toString();
  }
}

function keyId(use: " recipient" | " signer", suite: Suite, bytes: Bytes): string {
  return toHex(sha256(utf8(VERSION_TEXT + use), u16(suite.number), bytes));
}
