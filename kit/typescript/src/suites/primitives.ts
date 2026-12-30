// SPDX-License-Identifier: Apache-2.0 OR MIT
import * as crypto from "node:crypto";
import { concat, copyOf, u8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";

export type HashName = "sha256" | "sha384";

export const HASH_LENGTH: Readonly<Record<HashName, number>> = { sha256: 32, sha384: 48 };

export const AEAD_NONCE_LENGTH = 12;
export const AEAD_TAG_LENGTH = 16;

export function randomBytes(length: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(length));
}

export function sha256(...parts: readonly Uint8Array[]): Bytes {
  return digest("sha256", parts);
}

export function sha3(...parts: readonly Uint8Array[]): Bytes {
  return digest("sha3-256", parts);
}

export function sha512(data: Uint8Array): Bytes {
  // Node refuses 2 GiB or more in one update, and a file may be larger.
  const step = 2 ** 28;
  const parts: Uint8Array[] = [];
  for (let at = 0; at < data.length; at += step) parts.push(data.subarray(at, at + step));
  return digest("sha512", parts);
}

function digest(name: string, parts: readonly Uint8Array[]): Bytes {
  const hash = crypto.createHash(name);
  for (const part of parts) hash.update(part);
  return copyOf(hash.digest());
}

export function shake256(seed: Uint8Array, length: number): Bytes {
  return copyOf(crypto.createHash("shake256", { outputLength: length }).update(seed).digest());
}

export function hmac(hash: HashName, key: Uint8Array, data: Uint8Array): Bytes {
  return copyOf(crypto.createHmac(hash, key).update(data).digest());
}

/** HKDF of RFC 5869, both steps, with an empty salt. */
export function hkdf(hash: HashName, key: Uint8Array, info: Uint8Array, length: number): Bytes {
  return new Uint8Array(crypto.hkdfSync(hash, key, new Uint8Array(0), info, length));
}

/**
 * The first step of HKDF alone. HPKE needs the steps apart and the runtimes offer
 * only both together. RFC 5869 defines this one as a single HMAC.
 */
export function hkdfExtract(hash: HashName, salt: Uint8Array, key: Uint8Array): Bytes {
  return hmac(hash, salt, key);
}

/** The second step of HKDF alone, for output no longer than one hash. */
export function hkdfExpand(hash: HashName, key: Uint8Array, info: Uint8Array, length: number): Bytes {
  if (length > HASH_LENGTH[hash]) throw new RangeError("one block of HKDF is too short for this length");
  return hmac(hash, key, concat(info, u8(1))).slice(0, length);
}

/** Returns the ciphertext followed by its tag. */
export function aeadSeal(key: Bytes, nonce: Bytes, data: Uint8Array, plaintext: Uint8Array): Bytes {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: AEAD_TAG_LENGTH });
  cipher.setAAD(data);
  const body = cipher.update(plaintext);
  return concat(body, cipher.final(), cipher.getAuthTag());
}

/** Throws if the tag is wrong. */
export function aeadOpen(key: Bytes, nonce: Uint8Array, data: Uint8Array, sealed: Uint8Array): Bytes {
  const end = sealed.length - AEAD_TAG_LENGTH;
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: AEAD_TAG_LENGTH });
  decipher.setAAD(data);
  decipher.setAuthTag(sealed.subarray(end));
  const body = decipher.update(sealed.subarray(0, end));
  return concat(body, decipher.final());
}

export function equalInConstantTime(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
