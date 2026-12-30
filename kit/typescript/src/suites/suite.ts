// SPDX-License-Identifier: Apache-2.0 OR MIT
import { copyOf } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { hpkeOpen, hpkeSeal } from "./hpke.ts";
import type { SuiteParts } from "./parts.ts";
import { HASH_LENGTH, hkdf, hmac, sha512 } from "./primitives.ts";

export type SuiteName = "hybrid-x25519" | "hybrid-p384" | "pure-1024";

/** The lengths that a parser needs to find its way through a file. */
interface SuiteSizes {
  readonly enc: number;
  readonly tag: number;
  readonly signature: number;
}

/** How to make and check the keys of one use. */
export interface KeyRules {
  isSeed(seed: Uint8Array): boolean;
  isPublic(open: Bytes): Promise<boolean>;
  freshSeed(): Bytes;
  publicOf(seed: Uint8Array): Promise<Bytes>;
}

/**
 * One fixed set of algorithms. The rest of the library works through this and
 * never asks which suite it holds.
 */
export interface Suite {
  readonly number: number;
  readonly name: SuiteName;
  readonly sizes: SuiteSizes;
  readonly encryptionKeys: KeyRules;
  readonly signingKeys: KeyRules;
  /** Encrypts a file key to one recipient. */
  wrap(open: Bytes, info: Bytes, fileKey: Bytes): Promise<{ enc: Bytes; wrapped: Bytes }>;
  /** Throws if the entry was not made for this seed and this `info`. */
  unwrap(seed: Uint8Array, info: Bytes, enc: Uint8Array, wrapped: Uint8Array): Promise<Bytes>;
  sign(seed: Uint8Array, context: Bytes, body: Uint8Array): Promise<Bytes>;
  verify(open: Uint8Array, context: Bytes, body: Uint8Array, signature: Uint8Array): Promise<boolean>;
  /** A 32-byte key from the file key, by HKDF with the suite's hash. */
  deriveKey(fileKey: Bytes, info: Bytes): Bytes;
  authenticate(key: Bytes, data: Uint8Array): Bytes;
}

export function makeSuite(number: number, name: SuiteName, { kem, hpke, signature }: SuiteParts): Suite {
  return {
    number,
    name,
    sizes: { enc: kem.encLength, tag: HASH_LENGTH[hpke.hash], signature: signature.signatureLength },
    encryptionKeys: kem,
    signingKeys: signature,
    async wrap(open, info, fileKey) {
      const { enc, sealed } = await hpkeSeal(kem, hpke, open, info, fileKey);
      return { enc, wrapped: sealed };
    },
    unwrap: (seed, info, enc, wrapped) => hpkeOpen(kem, hpke, seed, copyOf(enc), info, copyOf(wrapped)),
    sign: (seed, context, body) => signature.sign(seed, context, sha512(body)),
    verify: (open, context, body, bytes) => signature.verify(open, context, sha512(body), bytes),
    deriveKey: (fileKey, info) => hkdf(hpke.hash, fileKey, info, 32),
    authenticate: (key, data) => hmac(hpke.hash, key, data),
  };
}
