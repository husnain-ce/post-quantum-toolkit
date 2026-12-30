// SPDX-License-Identifier: Apache-2.0 OR MIT
import { concat, u16, u64, u8, utf8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";

export const MAGIC = utf8("HFC");
export const FORMAT_VERSION = 0;
export const ID_LENGTH = 32;
export const WRAPPED_LENGTH = 48;
export const MAX_RECIPIENTS = 64;

/** One recipient's copy of the file key. */
export interface Entry {
  readonly recipientId: Uint8Array;
  readonly enc: Uint8Array;
  readonly wrapped: Uint8Array;
}

export interface Header {
  readonly suite: number;
  readonly policyId: Uint8Array;
  readonly policyVersion: number;
  readonly time: number;
  readonly purpose: string;
  /** Present exactly when the file is signed. */
  readonly signerId: Uint8Array | undefined;
  readonly entries: readonly Entry[];
}

export function encodeHeader(header: Header): Bytes {
  const purpose = utf8(header.purpose);
  const { signerId } = header;
  return concat(
    MAGIC,
    u8(FORMAT_VERSION),
    u16(header.suite),
    header.policyId,
    u64(header.policyVersion),
    u64(header.time),
    u8(purpose.length),
    purpose,
    u8(signerId === undefined ? 0 : 1),
    signerId ?? new Uint8Array(0),
    u16(header.entries.length),
    ...header.entries.flatMap(({ recipientId, enc, wrapped }) => [recipientId, enc, wrapped]),
  );
}
