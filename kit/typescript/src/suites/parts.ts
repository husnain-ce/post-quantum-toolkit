// SPDX-License-Identifier: Apache-2.0 OR MIT
import { utf8 } from "../shared/bytes.ts";
import { ecdsaP384, ed25519, p384, x25519 } from "./curves.ts";
import type { HpkeNumbers } from "./hpke.ts";
import { hybridKem, mlKem } from "./kem.ts";
import type { Kem } from "./kem.ts";
import { compositeSignature, pureSignature } from "./signature.ts";
import type { SignatureScheme } from "./signature.ts";

/** What a suite is made of. Compare the three below with section 2 of the specification. */
export interface SuiteParts {
  readonly kem: Kem;
  readonly hpke: HpkeNumbers;
  readonly signature: SignatureScheme;
}

const AES_256_GCM = 0x0002;

export const HYBRID_X25519: SuiteParts = {
  kem: hybridKem(mlKem("ML-KEM-768", 1184, 1088), x25519, Uint8Array.of(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)),
  hpke: { kem: 0x647a, kdf: 0x0001, aead: AES_256_GCM, hash: "sha256" },
  signature: compositeSignature("ML-DSA-65", 1952, 3309, ed25519, "COMPSIG-MLDSA65-Ed25519-SHA512"),
};

export const HYBRID_P384: SuiteParts = {
  kem: hybridKem(mlKem("ML-KEM-1024", 1568, 1568), p384, utf8("MLKEM1024-P384")),
  hpke: { kem: 0x0051, kdf: 0x0002, aead: AES_256_GCM, hash: "sha384" },
  signature: compositeSignature("ML-DSA-87", 2592, 4627, ecdsaP384, "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
};

export const PURE_1024: SuiteParts = {
  kem: mlKem("ML-KEM-1024", 1568, 1568),
  hpke: { kem: 0x0042, kdf: 0x0002, aead: AES_256_GCM, hash: "sha384" },
  signature: pureSignature("ML-DSA-87", 2592, 4627),
};
