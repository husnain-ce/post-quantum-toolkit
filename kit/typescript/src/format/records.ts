// SPDX-License-Identifier: Apache-2.0 OR MIT
import { concat, u64, u8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";

export const PIECE_LENGTH = 65536;
export const NONCE_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const MAX_PIECES = 65536;

/** What a record adds to its piece. */
export const RECORD_OVERHEAD = NONCE_LENGTH + GCM_TAG_LENGTH;
const FULL_RECORD = PIECE_LENGTH + RECORD_OVERHEAD;

/** The most plaintext that the format can hold: 4 GiB. */
export const MAX_PLAINTEXT = PIECE_LENGTH * MAX_PIECES;

/** An empty plaintext still has one piece, so that there is a last record. */
export function pieceCount(plaintextLength: number): number {
  return Math.max(1, Math.ceil(plaintextLength / PIECE_LENGTH));
}

/** The largest file that a reader looks at, given its limit on the plaintext. */
export function fileLimit(plaintextLimit: number): number {
  return plaintextLimit + RECORD_OVERHEAD * pieceCount(plaintextLimit) + 131072;
}

/** Ties a record to its place, and to being the last one or not. */
export function associatedData(index: number, last: boolean): Bytes {
  return concat(u64(index), u8(last ? 1 : 0));
}

/** The plaintext length that `total` bytes of records hold, or undefined if they do not divide. */
export function plaintextLengthOf(total: number): number | undefined {
  const count = Math.ceil(total / FULL_RECORD);
  if (count < 1 || count > MAX_PIECES) return undefined;
  const last = total - (count - 1) * FULL_RECORD;
  const shortest = count === 1 ? RECORD_OVERHEAD : RECORD_OVERHEAD + 1;
  return last < shortest ? undefined : total - count * RECORD_OVERHEAD;
}

/** The nonce and the sealed piece of one record. */
export function recordAt(records: Uint8Array, index: number): { nonce: Uint8Array; sealed: Uint8Array } {
  const start = index * FULL_RECORD;
  return {
    nonce: records.subarray(start, start + NONCE_LENGTH),
    sealed: records.subarray(start + NONCE_LENGTH, start + FULL_RECORD),
  };
}
