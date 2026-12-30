// SPDX-License-Identifier: Apache-2.0 OR MIT
import * as crypto from "node:crypto";
import { compareBytes, copyOf } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { randomBytes } from "./primitives.ts";

/** What key exchange and signatures on a curve have in common. */
interface CurveKeys {
  readonly secretLength: number;
  readonly publicLength: number;
  isSecret(secret: Uint8Array): boolean;
  isPublic(open: Uint8Array): boolean;
  publicOf(secret: Uint8Array): Bytes;
}

/** A classical key exchange, as the hybrid KEMs use it. */
export interface KeyExchange extends CurveKeys {
  /** Throws if the other side's key is not usable. */
  agree(secret: Uint8Array, other: Uint8Array): Bytes;
}

/** The classical half of a signature. The message is already domain separated. */
export interface ClassicalSignature extends CurveKeys {
  readonly signatureLength: number;
  sign(secret: Uint8Array, message: Uint8Array): Bytes;
  verify(open: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
}

/** Draws until the number is valid. That is nearly always the first one. */
export function freshSecret(curve: CurveKeys): Bytes {
  for (;;) {
    const secret = randomBytes(curve.secretLength);
    if (curve.isSecret(secret)) return secret;
  }
}

// Node and Bun take raw keys for these curves only inside DER. A key has a fixed
// length, so everything around it is constant. See RFC 8410 and RFC 5915. Bun
// refuses the shorter SEC1 form of a P-384 key, so PKCS #8 is used for all.
const DER = {
  x25519Secret: Buffer.from("302e020100300506032b656e04220420", "hex"),
  x25519Public: Buffer.from("302a300506032b656e032100", "hex"),
  ed25519Secret: Buffer.from("302e020100300506032b657004220420", "hex"),
  ed25519Public: Buffer.from("302a300506032b6570032100", "hex"),
  p384Secret: Buffer.from("3057020100301006072a8648ce3d020106052b810400220440303e0201010430", "hex"),
  p384SecretEnd: Buffer.from("a00706052b81040022", "hex"),
  p384Public: Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex"),
};

function secretKey(prefix: Buffer, secret: Uint8Array): crypto.KeyObject {
  return crypto.createPrivateKey({ key: Buffer.concat([prefix, secret]), format: "der", type: "pkcs8" });
}

function publicKey(prefix: Buffer, open: Uint8Array): crypto.KeyObject {
  return crypto.createPublicKey({ key: Buffer.concat([prefix, open]), format: "der", type: "spki" });
}

function publicBytes(prefix: Buffer, secret: crypto.KeyObject): Bytes {
  const der = crypto.createPublicKey(secret).export({ format: "der", type: "spki" });
  return copyOf(der.subarray(prefix.length));
}

const FIELD_25519 = 2n ** 255n - 19n;

export const x25519: KeyExchange = {
  secretLength: 32,
  publicLength: 32,
  isSecret: (secret) => secret.length === 32,
  isPublic: (open) => open.length === 32 && toInteger(copyOf(open).reverse()) < FIELD_25519,
  publicOf: (secret) => publicBytes(DER.x25519Public, secretKey(DER.x25519Secret, secret)),
  agree(secret, other) {
    // The sender's half is a public key too. The runtime would accept a second
    // spelling of the same point, and other readers would not.
    if (!x25519.isPublic(other)) throw new Error("invalid X25519 public key");
    const shared = crypto.diffieHellman({
      privateKey: secretKey(DER.x25519Secret, secret),
      publicKey: publicKey(DER.x25519Public, other),
    });
    // Both runtimes refuse this themselves today. The format demands it, so we
    // do not depend on that.
    if (shared.every((byte) => byte === 0)) throw new Error("the shared secret is zero");
    return copyOf(shared);
  },
};

const P384_NAME = "secp384r1";
const P384_ORDER = Buffer.from(
  "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
  "hex",
);
const P384_HALF_ORDER = (toInteger(P384_ORDER) - 1n) / 2n;
const ZERO_48 = new Uint8Array(48);

function isP384Scalar(secret: Uint8Array): boolean {
  return secret.length === 48 && compareBytes(secret, ZERO_48) > 0 && compareBytes(secret, P384_ORDER) < 0;
}

function isP384Point(open: Uint8Array): boolean {
  // The first byte is checked here because OpenSSL also takes other encodings.
  if (open.length !== 97 || open[0] !== 4) return false;
  try {
    crypto.ECDH.convertKey(open, P384_NAME);
    return true;
  } catch {
    return false;
  }
}

function p384Exchange(secret: Uint8Array): crypto.ECDH {
  const ecdh = crypto.createECDH(P384_NAME);
  ecdh.setPrivateKey(secret);
  return ecdh;
}

const p384Keys: CurveKeys = {
  secretLength: 48,
  publicLength: 97,
  isSecret: isP384Scalar,
  isPublic: isP384Point,
  publicOf: (secret) => copyOf(p384Exchange(secret).getPublicKey()),
};

export const p384: KeyExchange = {
  ...p384Keys,
  agree(secret, other) {
    if (!isP384Point(other)) throw new Error("not a point on the curve");
    return copyOf(p384Exchange(secret).computeSecret(other));
  },
};

export const ed25519: ClassicalSignature = {
  secretLength: 32,
  publicLength: 32,
  signatureLength: 64,
  isSecret: (secret) => secret.length === 32,
  isPublic: (open) => open.length === 32,
  publicOf: (secret) => publicBytes(DER.ed25519Public, secretKey(DER.ed25519Secret, secret)),
  sign: (secret, message) => copyOf(crypto.sign(null, message, secretKey(DER.ed25519Secret, secret))),
  verify: (open, message, signature) => crypto.verify(null, message, publicKey(DER.ed25519Public, open), signature),
};

export const ecdsaP384: ClassicalSignature = {
  ...p384Keys,
  signatureLength: 96,
  sign(secret, message) {
    const key = secretKey(DER.p384Secret, Buffer.concat([secret, DER.p384SecretEnd]));
    for (;;) {
      const signature = copyOf(crypto.sign("sha384", message, { key, dsaEncoding: "ieee-p1363" }));
      if (isLowEcdsa(signature)) return signature;
    }
  },
  verify(open, message, signature) {
    if (!isLowEcdsa(signature)) return false;
    const key = publicKey(DER.p384Public, open);
    return crypto.verify("sha384", message, { key, dsaEncoding: "ieee-p1363" }, signature);
  },
};

/**
 * If `r || s` is a valid signature, so is `r || n - s`. Only the lower one counts,
 * so nobody can turn one signed file into two.
 */
export function isLowEcdsa(signature: Uint8Array): boolean {
  if (signature.length !== 96 || !isP384Scalar(signature.subarray(0, 48))) return false;
  const s = toInteger(signature.subarray(48));
  return s >= 1n && s <= P384_HALF_ORDER;
}

/** Reads a big-endian number. Only for public values: it is not constant time. */
function toInteger(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
}
