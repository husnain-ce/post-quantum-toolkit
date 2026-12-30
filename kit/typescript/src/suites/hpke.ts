// SPDX-License-Identifier: Apache-2.0 OR MIT
import { concat, u16, u8, utf8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import type { Kem } from "./kem.ts";
import { AEAD_NONCE_LENGTH, aeadOpen, aeadSeal, hkdfExpand, hkdfExtract } from "./primitives.ts";
import type { HashName } from "./primitives.ts";

/** The three registered numbers of an HPKE suite, and the hash behind the KDF. */
export interface HpkeNumbers {
  readonly kem: number;
  readonly kdf: number;
  readonly aead: number;
  readonly hash: HashName;
}

const EMPTY = new Uint8Array(0);

/**
 * Key and nonce of RFC 9180, section 5.1, in base mode. Not every runtime we
 * support has HPKE with these KEMs, so the steps of appendix A are spelled out.
 */
export function keySchedule(numbers: HpkeNumbers, secret: Bytes, info: Uint8Array): { key: Bytes; nonce: Bytes } {
  const { hash } = numbers;
  const suiteId = concat(utf8("HPKE"), u16(numbers.kem), u16(numbers.kdf), u16(numbers.aead));
  const extract = (salt: Uint8Array, label: string, input: Uint8Array) =>
    hkdfExtract(hash, salt, concat(utf8("HPKE-v1"), suiteId, utf8(label), input));
  const expand = (key: Bytes, label: string, context: Uint8Array, length: number) =>
    hkdfExpand(hash, key, concat(u16(length), utf8("HPKE-v1"), suiteId, utf8(label), context), length);

  const context = concat(u8(0), extract(EMPTY, "psk_id_hash", EMPTY), extract(EMPTY, "info_hash", info));
  const master = extract(secret, "secret", EMPTY);
  return {
    key: expand(master, "key", context, 32),
    nonce: expand(master, "base_nonce", context, AEAD_NONCE_LENGTH),
  };
}

/**
 * Single-shot sealing with empty associated data. The nonce is fixed by the key
 * schedule. That is safe because every call makes its own secret, and the key is
 * used once and never leaves this function.
 */
export async function hpkeSeal(
  kem: Kem,
  numbers: HpkeNumbers,
  open: Bytes,
  info: Bytes,
  plaintext: Bytes,
): Promise<{ enc: Bytes; sealed: Bytes }> {
  const { enc, secret } = await kem.encapsulate(open);
  const { key, nonce } = keySchedule(numbers, secret, info);
  return { enc, sealed: aeadSeal(key, nonce, EMPTY, plaintext) };
}

/** Throws if anything does not fit. */
export async function hpkeOpen(
  kem: Kem,
  numbers: HpkeNumbers,
  seed: Uint8Array,
  enc: Bytes,
  info: Bytes,
  sealed: Bytes,
): Promise<Bytes> {
  const { key, nonce } = keySchedule(numbers, await kem.decapsulate(seed, enc), info);
  return aeadOpen(key, nonce, EMPTY, sealed);
}
