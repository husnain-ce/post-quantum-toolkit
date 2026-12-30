// SPDX-License-Identifier: Apache-2.0 OR MIT
import { types } from "node:util";

/** Bytes that own their memory, as WebCrypto wants them. */
export type Bytes = Uint8Array<ArrayBuffer>;

/** Starts the text of every hash and key derivation that this format defines. */
export const VERSION_TEXT = "hybrid-file-crypto/v0";

/** Unlike `instanceof`, this also knows arrays from another realm, as in some test runners. */
export function isBytes(value: unknown): value is Uint8Array {
  if (!types.isUint8Array(value)) return false;
  if (value.byteLength > 0) return true;
  // Both a detached view and a window past the end of a resized buffer report
  // zero bytes. Unlike an empty view, neither can be iterated.
  try {
    value.values();
    return true;
  } catch {
    return false;
  }
}

export function utf8(text: string): Bytes {
  return new TextEncoder().encode(text);
}

export function concat(...parts: readonly Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/**
 * A real copy. `slice` would not do: on a Buffer it returns a view of the same
 * memory, and the caller could then change the bytes while we wait.
 */
export function copyOf(bytes: Uint8Array): Bytes {
  return new Uint8Array(bytes);
}

export function u8(value: number): Bytes {
  return Uint8Array.of(value);
}

export function u16(value: number): Bytes {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value);
  return out;
}

export function u64(value: number): Bytes {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length).toString("hex");
}

/** Orders by the first byte that differs. */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  return Buffer.compare(a, b);
}

/**
 * Decodes UTF-8 and returns undefined if it is not valid. A byte order mark is
 * kept as a character, so that a strict reader sees it and refuses it.
 */
export function strictUtf8(bytes: Uint8Array): string | undefined {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return undefined;
  }
}
