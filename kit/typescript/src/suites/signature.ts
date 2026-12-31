// SPDX-License-Identifier: Apache-2.0 OR MIT
import { VERSION_TEXT, concat, u8, utf8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import type { ClassicalSignature } from "./curves.ts";
import { freshSecret } from "./curves.ts";
import { randomBytes } from "./primitives.ts";
import { postQuantum } from "./webcrypto.ts";
import type { MlDsaName, PostQuantumSubtle } from "./webcrypto.ts";

/** Signs a SHA-512 digest under a context string. Keys are seeds. */
export interface SignatureScheme {
  readonly signatureLength: number;
  isSeed(seed: Uint8Array): boolean;
  isPublic(open: Uint8Array): Promise<boolean>;
  freshSeed(): Bytes;
  publicOf(seed: Uint8Array): Promise<Bytes>;
  /** The exact bytes that ML-DSA signs. */
  message(context: Bytes, digest: Bytes): Bytes;
  sign(seed: Uint8Array, context: Bytes, digest: Bytes): Promise<Bytes>;
  verify(open: Uint8Array, context: Bytes, digest: Bytes, signature: Uint8Array): Promise<boolean>;
}

const ML_DSA_SEED_LENGTH = 32;

/** Pure ML-DSA of FIPS 204, with the runtime's own randomness. */
export function mlDsa(name: MlDsaName) {
  const importSeed = (subtle: PostQuantumSubtle, seed: Uint8Array) =>
    subtle.importKey("raw-seed", new Uint8Array(seed), name, false, ["sign"]);
  return {
    async publicOf(seed: Uint8Array): Promise<Bytes> {
      const subtle = await postQuantum();
      const open = await subtle.getPublicKey(await importSeed(subtle, seed), ["verify"]);
      return new Uint8Array(await subtle.exportKey("raw-public", open));
    },
    async sign(seed: Uint8Array, context: Bytes, message: Bytes): Promise<Bytes> {
      const subtle = await postQuantum();
      return new Uint8Array(await subtle.sign({ name, context }, await importSeed(subtle, seed), message));
    },
    async verify(open: Uint8Array, context: Bytes, message: Bytes, signature: Uint8Array): Promise<boolean> {
      const subtle = await postQuantum();
      const key = await subtle.importKey("raw-public", new Uint8Array(open), name, true, ["verify"]);
      return subtle.verify({ name, context }, key, new Uint8Array(signature), message);
    },
  };
}

export function pureSignature(name: MlDsaName, publicLength: number, signatureLength: number): SignatureScheme {
  const pq = mlDsa(name);
  const message = (_context: Bytes, digest: Bytes) => concat(utf8(`${VERSION_TEXT} pure-1024`), digest);
  return {
    signatureLength,
    isSeed: (seed) => seed.length === ML_DSA_SEED_LENGTH,
    isPublic: async (open) => open.length === publicLength,
    freshSeed: () => randomBytes(ML_DSA_SEED_LENGTH),
    publicOf: pq.publicOf,
    message,
    sign: (seed, context, digest) => pq.sign(seed, context, message(context, digest)),
    verify: (open, context, digest, signature) => pq.verify(open, context, message(context, digest), signature),
  };
}

/**
 * Composite ML-DSA of RFC 10073. Both halves sign the same message, and `label`
 * inside it names the pair, so a half cannot be lifted out and used alone.
 */
export function compositeSignature(
  name: MlDsaName,
  pqPublicLength: number,
  pqSignatureLength: number,
  classical: ClassicalSignature,
  label: string,
): SignatureScheme {
  const pq = mlDsa(name);
  const seedLength = ML_DSA_SEED_LENGTH + classical.secretLength;
  const publicLength = pqPublicLength + classical.publicLength;
  const labelBytes = utf8(label);
  const message = (context: Bytes, digest: Bytes) =>
    concat(utf8("CompositeAlgorithmSignatures2025"), labelBytes, u8(context.length), context, digest);

  return {
    signatureLength: pqSignatureLength + classical.signatureLength,
    isSeed: (seed) => seed.length === seedLength && classical.isSecret(seed.subarray(ML_DSA_SEED_LENGTH)),
    isPublic: async (open) => open.length === publicLength && classical.isPublic(open.subarray(pqPublicLength)),
    freshSeed: () => concat(randomBytes(ML_DSA_SEED_LENGTH), freshSecret(classical)),
    async publicOf(seed) {
      const pqPublic = await pq.publicOf(seed.subarray(0, ML_DSA_SEED_LENGTH));
      return concat(pqPublic, classical.publicOf(seed.subarray(ML_DSA_SEED_LENGTH)));
    },
    message,
    async sign(seed, context, digest) {
      const signed = message(context, digest);
      const pqSignature = await pq.sign(seed.subarray(0, ML_DSA_SEED_LENGTH), labelBytes, signed);
      return concat(pqSignature, classical.sign(seed.subarray(ML_DSA_SEED_LENGTH), signed));
    },
    async verify(open, context, digest, signature) {
      const signed = message(context, digest);
      const pqPart = signature.subarray(0, pqSignatureLength);
      const pqHolds = await pq.verify(open.subarray(0, pqPublicLength), labelBytes, signed, pqPart);
      return (
        pqHolds && classical.verify(open.subarray(pqPublicLength), signed, signature.subarray(pqSignatureLength))
      );
    },
  };
}
