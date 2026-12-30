// SPDX-License-Identifier: Apache-2.0 OR MIT
import type { Bytes } from "../shared/bytes.ts";
import type { KeyRules, Suite, SuiteName } from "../suites/index.ts";
import { EncryptionKey, VerificationKey } from "./public.ts";
import { badKey, encodeKey } from "./text.ts";

export let unwrapFileKey: (
  key: DecryptionKey,
  info: Bytes,
  enc: Uint8Array,
  wrapped: Uint8Array,
) => Promise<Bytes>;
export let signBody: (key: SigningKey, context: Bytes, body: Uint8Array) => Promise<Bytes>;

/** `console.log` and `util.inspect` look for this method in Node and in Bun. */
const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/** The secret key of a recipient. It opens every file made for its public half. */
export class DecryptionKey {
  readonly suite: SuiteName;
  /** The recipient ID, the same as that of the public half. */
  readonly id: string;
  readonly publicKey: EncryptionKey;
  readonly #suite: Suite;
  readonly #seed: Bytes;

  private constructor(suite: Suite, seed: Bytes, publicKey: EncryptionKey) {
    this.suite = suite.name;
    this.id = publicKey.id;
    this.publicKey = publicKey;
    this.#suite = suite;
    this.#seed = seed;
    Object.freeze(this);
  }

  static {
    unwrapFileKey = (key, info, enc, wrapped) => key.#suite.unwrap(key.#seed, info, enc, wrapped);
  }

  /** @internal */
  static async from(suite: Suite, seed: Bytes): Promise<DecryptionKey> {
    const open = await publicHalf(suite.encryptionKeys, seed);
    return new DecryptionKey(suite, seed, await EncryptionKey.from(suite, open));
  }

  /** The secret key as text. Whoever has it can open the files, so store it with care. */
  exportSecretText(): string {
    return encodeKey("secret-decryption", this.#suite, this.#seed);
  }

  toString(): string {
    return `DecryptionKey(${this.suite}, id ${this.id}, secret hidden)`;
  }

  toJSON(): string {
    return this.toString();
  }

  /** @internal */
  [INSPECT](): string {
    return this.toString();
  }
}

/** The secret key of a signer. */
export class SigningKey {
  readonly suite: SuiteName;
  /** The signer ID, the same as that of the public half. */
  readonly id: string;
  readonly publicKey: VerificationKey;
  readonly #suite: Suite;
  readonly #seed: Bytes;

  private constructor(suite: Suite, seed: Bytes, publicKey: VerificationKey) {
    this.suite = suite.name;
    this.id = publicKey.id;
    this.publicKey = publicKey;
    this.#suite = suite;
    this.#seed = seed;
    Object.freeze(this);
  }

  static {
    signBody = (key, context, body) => key.#suite.sign(key.#seed, context, body);
  }

  /** @internal */
  static async from(suite: Suite, seed: Bytes): Promise<SigningKey> {
    const open = await publicHalf(suite.signingKeys, seed);
    return new SigningKey(suite, seed, await VerificationKey.from(suite, open));
  }

  /** The secret key as text. Whoever has it can sign as you, so store it with care. */
  exportSecretText(): string {
    return encodeKey("secret-signing", this.#suite, this.#seed);
  }

  toString(): string {
    return `SigningKey(${this.suite}, id ${this.id}, secret hidden)`;
  }

  toJSON(): string {
    return this.toString();
  }

  /** @internal */
  [INSPECT](): string {
    return this.toString();
  }
}

function publicHalf(rules: KeyRules, seed: Bytes): Promise<Bytes> {
  if (!rules.isSeed(seed)) throw badKey("it is not a secret key of its suite");
  return rules.publicOf(seed);
}
