// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import * as hfc from "../src/api.ts";
import type { ErrorKind, SuiteName } from "../src/api.ts";

/** A fixed time, so that no test depends on the clock. */
export const NOW = 1_798_600_000;

export interface Setup {
  readonly policy: hfc.Policy;
  readonly purpose: string;
  readonly key: hfc.DecryptionKey;
  readonly signer: hfc.SigningKey | undefined;
}

/** Fresh keys and a policy for one suite. */
export async function setup(suite: SuiteName, signed: boolean): Promise<Setup> {
  return {
    policy: hfc.newPolicy([{ name: "test", suite, signed }]),
    purpose: "test",
    key: await hfc.generateDecryptionKey(suite),
    signer: signed ? await hfc.generateSigningKey(suite) : undefined,
  };
}

export function seal({ policy, purpose, key, signer }: Setup, plaintext: Uint8Array): Promise<Uint8Array> {
  return hfc.seal(plaintext, { policy, purpose, recipients: [key.publicKey], signingKey: signer, now: NOW });
}

export function open({ policy, purpose, key, signer }: Setup, file: Uint8Array): Promise<hfc.OpenedFile> {
  return hfc.open(file, { policy, purpose, key, trustedSigners: signer ? [signer.publicKey] : [], now: NOW });
}

/** Expects an error of one kind and returns its message. */
export async function refused(
  kind: ErrorKind,
  work: Promise<unknown> | (() => unknown),
  what = "",
): Promise<string> {
  try {
    await (typeof work === "function" ? work() : work);
  } catch (error) {
    assert.ok(error instanceof hfc.HybridFileError, `${what}: ${String(error)}`);
    assert.equal(error.kind, kind, `${what}: ${error.message}`);
    return error.message;
  }
  return assert.fail(`${what}: expected ${kind}, but it was accepted`);
}

/** Bytes that differ from place to place, so that swapped pieces would show. */
export function pattern(length: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, (_, index) => (index * 31 + (index >> 8) * 7) & 0xff);
}

export function same(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.compare(a, b) === 0;
}

export function hex(text: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(Buffer.from(text, "hex"));
}

/** Every suite, unsigned and signed. */
export const COMBINATIONS = hfc.SUITE_NAMES.flatMap((suite) => [false, true].map((signed) => ({ suite, signed })));
