// SPDX-License-Identifier: Apache-2.0 OR MIT
import { concat } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { freshSecret } from "./curves.ts";
import type { KeyExchange } from "./curves.ts";
import { randomBytes, sha3, shake256 } from "./primitives.ts";
import { postQuantum } from "./webcrypto.ts";
import type { MlKemName, PostQuantumSubtle } from "./webcrypto.ts";

/** A key encapsulation mechanism that works from seeds. */
export interface Kem {
  readonly publicLength: number;
  readonly encLength: number;
  isSeed(seed: Uint8Array): boolean;
  isPublic(open: Bytes): Promise<boolean>;
  freshSeed(): Bytes;
  publicOf(seed: Uint8Array): Promise<Bytes>;
  encapsulate(open: Bytes): Promise<{ enc: Bytes; secret: Bytes }>;
  decapsulate(seed: Uint8Array, enc: Bytes): Promise<Bytes>;
}

const ML_KEM_SEED_LENGTH = 64;
const HYBRID_SEED_LENGTH = 32;

/** ML-KEM alone. The seed is `d` then `z`. */
export function mlKem(name: MlKemName, publicLength: number, encLength: number): Kem {
  const importPublic = (subtle: PostQuantumSubtle, open: Bytes) =>
    subtle.importKey("raw-public", open, name, true, ["encapsulateBits"]);
  const importSeed = (subtle: PostQuantumSubtle, seed: Uint8Array) =>
    subtle.importKey("raw-seed", new Uint8Array(seed), name, false, ["decapsulateBits"]);
  return {
    publicLength,
    encLength,
    isSeed: (seed) => seed.length === ML_KEM_SEED_LENGTH,
    async isPublic(open) {
      // Asked first, so that an unsupported runtime is not reported as a bad key.
      const subtle = await postQuantum();
      if (open.length !== publicLength) return false;
      // The runtime checks ML-KEM coefficients on import.
      try {
        await importPublic(subtle, open);
        return true;
      } catch {
        return false;
      }
    },
    freshSeed: () => randomBytes(ML_KEM_SEED_LENGTH),
    async publicOf(seed) {
      const subtle = await postQuantum();
      const open = await subtle.getPublicKey(await importSeed(subtle, seed), ["encapsulateBits"]);
      return new Uint8Array(await subtle.exportKey("raw-public", open));
    },
    async encapsulate(open) {
      const subtle = await postQuantum();
      const result = await subtle.encapsulateBits(name, await importPublic(subtle, open));
      return { enc: new Uint8Array(result.ciphertext), secret: new Uint8Array(result.sharedKey) };
    },
    async decapsulate(seed, enc) {
      const subtle = await postQuantum();
      return new Uint8Array(await subtle.decapsulateBits(name, await importSeed(subtle, seed), enc));
    },
  };
}

/**
 * ML-KEM and a classical key exchange in one, so that breaking one of them is not
 * enough. Appendix A of the specification gives the order of the bytes. `label`
 * comes last in the hash and keeps the two hybrids apart.
 */
export function hybridKem(pq: Kem, classical: KeyExchange, label: Bytes): Kem {
  const expand = (seed: Uint8Array) => {
    const x = shake256(seed, ML_KEM_SEED_LENGTH + classical.secretLength);
    return { pqSeed: x.subarray(0, ML_KEM_SEED_LENGTH), secret: x.subarray(ML_KEM_SEED_LENGTH) };
  };
  const isSeed = (seed: Uint8Array) =>
    seed.length === HYBRID_SEED_LENGTH && classical.isSecret(expand(seed).secret);

  return {
    publicLength: pq.publicLength + classical.publicLength,
    encLength: pq.encLength + classical.publicLength,
    isSeed,
    isPublic: async (open) =>
      (await pq.isPublic(open.slice(0, pq.publicLength))) && classical.isPublic(open.subarray(pq.publicLength)),
    freshSeed() {
      for (;;) {
        const seed = randomBytes(HYBRID_SEED_LENGTH);
        if (isSeed(seed)) return seed;
      }
    },
    async publicOf(seed) {
      const { pqSeed, secret } = expand(seed);
      return concat(await pq.publicOf(pqSeed), classical.publicOf(secret));
    },
    async encapsulate(open) {
      const inner = await pq.encapsulate(open.slice(0, pq.publicLength));
      const theirs = open.subarray(pq.publicLength);
      const secret = freshSecret(classical);
      const ours = classical.publicOf(secret);
      const shared = classical.agree(secret, theirs);
      return { enc: concat(inner.enc, ours), secret: sha3(inner.secret, shared, ours, theirs, label) };
    },
    async decapsulate(seed, enc) {
      const { pqSeed, secret } = expand(seed);
      const inner = await pq.decapsulate(pqSeed, enc.slice(0, pq.encLength));
      const theirs = enc.subarray(pq.encLength);
      const shared = classical.agree(secret, theirs);
      return sha3(inner, shared, theirs, classical.publicOf(secret), label);
    },
  };
}
