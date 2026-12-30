// SPDX-License-Identifier: Apache-2.0 OR MIT
import { UnsupportedRuntimeError } from "../shared/errors.ts";
import type { Bytes } from "../shared/bytes.ts";
import { compareBytes, utf8 } from "../shared/bytes.ts";

type Use = "encapsulateBits" | "decapsulateBits" | "sign" | "verify";
type KeyFormat = "raw-seed" | "raw-public";

export type MlKemName = "ML-KEM-768" | "ML-KEM-1024";
export type MlDsaName = "ML-DSA-65" | "ML-DSA-87";

/** An opaque key of the runtime. */
export type RuntimeKey = object;

/**
 * The newer half of WebCrypto that we call. The published type packages do not
 * describe it yet.
 */
export interface PostQuantumSubtle {
  importKey(format: KeyFormat, data: Bytes, name: string, extractable: boolean, uses: Use[]): Promise<RuntimeKey>;
  exportKey(format: KeyFormat, key: RuntimeKey): Promise<ArrayBuffer>;
  getPublicKey(key: RuntimeKey, uses: Use[]): Promise<RuntimeKey>;
  encapsulateBits(name: string, key: RuntimeKey): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(name: string, key: RuntimeKey, ciphertext: Bytes): Promise<ArrayBuffer>;
  sign(how: { name: string; context: Bytes }, key: RuntimeKey, data: Bytes): Promise<ArrayBuffer>;
  verify(how: { name: string; context: Bytes }, key: RuntimeKey, signature: Bytes, data: Bytes): Promise<boolean>;
}

let checked: Promise<PostQuantumSubtle> | undefined;

/**
 * The only way to the runtime's ML-KEM and ML-DSA. The first call tests them,
 * and if the test fails, this and every later call is refused.
 */
export function postQuantum(): Promise<PostQuantumSubtle> {
  checked ??= checkRuntime(globalThis.crypto?.subtle as unknown as PostQuantumSubtle);
  return checked;
}

/**
 * Tests what the runtime can do and does not ask for its name or version. A
 * runtime that ignores the ML-DSA context would sign and verify happily, but its
 * signatures would mean something else, so that case is tested by itself.
 */
export async function checkRuntime(subtle: PostQuantumSubtle): Promise<PostQuantumSubtle> {
  let sound: boolean;
  try {
    sound =
      (await mlKemAgrees(subtle, "ML-KEM-768")) &&
      (await mlKemAgrees(subtle, "ML-KEM-1024")) &&
      (await mlDsaContextsHold(subtle, "ML-DSA-65")) &&
      (await mlDsaContextsHold(subtle, "ML-DSA-87"));
  } catch {
    throw new UnsupportedRuntimeError(
      "This runtime does not offer ML-KEM and ML-DSA with context strings in WebCrypto.",
    );
  }
  if (!sound) {
    throw new UnsupportedRuntimeError("The ML-KEM or ML-DSA of this runtime gave a wrong result in the self-test.");
  }
  return subtle;
}

// Getting a public key object can work even when the runtime cannot
// exchange its bytes with another program. Exercise both file operations.
async function publicFromBytes(
  subtle: PostQuantumSubtle, secret: RuntimeKey, name: MlKemName | MlDsaName, use: "encapsulateBits" | "verify",
): Promise<RuntimeKey> {
  const key = await subtle.getPublicKey(secret, [use]);
  const bytes = new Uint8Array(await subtle.exportKey("raw-public", key));
  return subtle.importKey("raw-public", bytes, name, true, [use]);
}

async function mlKemAgrees(subtle: PostQuantumSubtle, name: MlKemName): Promise<boolean> {
  const secret = await subtle.importKey("raw-seed", new Uint8Array(64), name, false, ["decapsulateBits"]);
  const open = await publicFromBytes(subtle, secret, name, "encapsulateBits");
  const { sharedKey, ciphertext } = await subtle.encapsulateBits(name, open);
  const again = await subtle.decapsulateBits(name, secret, new Uint8Array(ciphertext));
  return compareBytes(new Uint8Array(sharedKey), new Uint8Array(again)) === 0;
}

async function mlDsaContextsHold(subtle: PostQuantumSubtle, name: MlDsaName): Promise<boolean> {
  const secret = await subtle.importKey("raw-seed", new Uint8Array(32), name, false, ["sign"]);
  const open = await publicFromBytes(subtle, secret, name, "verify");
  const message = utf8("message");
  const signature = new Uint8Array(await subtle.sign({ name, context: utf8("one") }, secret, message));
  const same = await subtle.verify({ name, context: utf8("one") }, open, signature, message);
  const other = await subtle.verify({ name, context: utf8("two") }, open, signature, message);
  const none = await subtle.verify({ name, context: new Uint8Array(0) }, open, signature, message);
  return same && !other && !none;
}
