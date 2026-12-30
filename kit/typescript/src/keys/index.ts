// SPDX-License-Identifier: Apache-2.0 OR MIT
import { requireSuite } from "../suites/index.ts";
import type { SuiteName } from "../suites/index.ts";
import { EncryptionKey, VerificationKey } from "./public.ts";
import { DecryptionKey, SigningKey } from "./secret.ts";
import { decodeKey } from "./text.ts";

export { EncryptionKey, VerificationKey, verifyBody, wrapFileKey } from "./public.ts";
export { DecryptionKey, SigningKey, signBody, unwrapFileKey } from "./secret.ts";

/** Makes a key that opens files. Its `publicKey` goes to those who write them. */
export async function generateDecryptionKey(suite: SuiteName): Promise<DecryptionKey> {
  const chosen = requireSuite(suite);
  return DecryptionKey.from(chosen, chosen.encryptionKeys.freshSeed());
}

/** Makes a key that signs files. Its `publicKey` goes to those who read them. */
export async function generateSigningKey(suite: SuiteName): Promise<SigningKey> {
  const chosen = requireSuite(suite);
  return SigningKey.from(chosen, chosen.signingKeys.freshSeed());
}

/** Reads a public encryption key, from its text or from the content of a key file. */
export async function parseEncryptionKey(text: string | Uint8Array): Promise<EncryptionKey> {
  const { suite, key } = decodeKey(text, "public-encryption");
  return EncryptionKey.from(suite, key);
}

/** Reads a secret decryption key, from its text or from the content of a key file. */
export async function parseDecryptionKey(text: string | Uint8Array): Promise<DecryptionKey> {
  const { suite, key } = decodeKey(text, "secret-decryption");
  return DecryptionKey.from(suite, key);
}

/** Reads a public verification key, from its text or from the content of a key file. */
export async function parseVerificationKey(text: string | Uint8Array): Promise<VerificationKey> {
  const { suite, key } = decodeKey(text, "public-verification");
  return VerificationKey.from(suite, key);
}

/** Reads a secret signing key, from its text or from the content of a key file. */
export async function parseSigningKey(text: string | Uint8Array): Promise<SigningKey> {
  const { suite, key } = decodeKey(text, "secret-signing");
  return SigningKey.from(suite, key);
}
