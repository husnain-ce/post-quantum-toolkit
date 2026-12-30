// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { copyOf, toHex, utf8 } from "../src/shared/bytes.ts";
import { ecdsaP384, isLowEcdsa } from "../src/suites/curves.ts";
import { hpkeOpen, hpkeSeal, keySchedule } from "../src/suites/hpke.ts";
import { HYBRID_P384, HYBRID_X25519, PURE_1024 } from "../src/suites/parts.ts";
import type { SuiteParts } from "../src/suites/parts.ts";
import { hkdf, hkdfExpand, hkdfExtract } from "../src/suites/primitives.ts";
import { hex } from "./helpers.ts";

const ALL: readonly SuiteParts[] = [HYBRID_X25519, HYBRID_P384, PURE_1024];
const EMPTY = new Uint8Array(0);

interface HpkeVector {
  readonly kem_id: number;
  readonly kdf_id: number;
  readonly aead_id: number;
  readonly info: string;
  readonly skRm: string;
  readonly pkRm: string;
  readonly enc: string;
  readonly shared_secret: string;
  readonly key: string;
  readonly base_nonce: string;
}

test("official HPKE vectors: public key, shared secret, key and nonce", async () => {
  const file = new URL("data/hpke-pq.json", import.meta.url);
  const vectors: HpkeVector[] = JSON.parse(readFileSync(file, "utf8")).vectors;
  assert.equal(vectors.length, 3);
  for (const vector of vectors) {
    const parts = ALL.find(({ hpke }) => hpke.kem === vector.kem_id);
    assert.ok(parts);
    assert.equal(vector.kdf_id, parts.hpke.kdf);
    assert.equal(toHex(await parts.kem.publicOf(hex(vector.skRm))), vector.pkRm);
    const secret = await parts.kem.decapsulate(hex(vector.skRm), hex(vector.enc));
    assert.equal(toHex(secret), vector.shared_secret);
    // The X-Wing vector names another cipher. Its key is as long as ours, so the
    // key schedule can still be checked under that number.
    const { key, nonce } = keySchedule({ ...parts.hpke, aead: vector.aead_id }, secret, hex(vector.info));
    assert.equal(toHex(key), vector.key);
    assert.equal(toHex(nonce), vector.base_nonce);
  }
});

test("RFC 5869, test cases 1 and 3", () => {
  const input = hex("0b".repeat(22));
  const first = hkdfExtract("sha256", hex("000102030405060708090a0b0c"), input);
  assert.equal(toHex(first), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
  assert.equal(
    toHex(hkdfExpand("sha256", first, hex("f0f1f2f3f4f5f6f7f8f9"), 32)),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
  );
  assert.equal(
    toHex(hkdf("sha256", input, EMPTY, 42)),
    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
  );
});

test("the two steps of HKDF give what the runtime's HKDF gives", () => {
  for (const hash of ["sha256", "sha384"] as const) {
    const apart = hkdfExpand(hash, hkdfExtract(hash, EMPTY, utf8("key")), utf8("info"), 32);
    assert.deepEqual(apart, hkdf(hash, utf8("key"), utf8("info"), 32));
    assert.throws(() => hkdfExpand(hash, utf8("key"), utf8("info"), 49));
  }
});

test("HPKE opens only with the same key, info and bytes", async () => {
  const flipped = (bytes: Uint8Array) => {
    const changed = copyOf(bytes);
    changed[0] = (changed[0] ?? 0) ^ 1;
    return changed;
  };
  for (const { kem, hpke } of ALL) {
    const seed = kem.freshSeed();
    const info = utf8("info");
    const { enc, sealed } = await hpkeSeal(kem, hpke, await kem.publicOf(seed), info, utf8("secret"));
    assert.equal(enc.length, kem.encLength);
    assert.deepEqual(await hpkeOpen(kem, hpke, seed, enc, info, sealed), utf8("secret"));
    await assert.rejects(hpkeOpen(kem, hpke, kem.freshSeed(), enc, info, sealed));
    await assert.rejects(hpkeOpen(kem, hpke, seed, enc, utf8("other"), sealed));
    await assert.rejects(hpkeOpen(kem, hpke, seed, flipped(enc), info, sealed));
    await assert.rejects(hpkeOpen(kem, hpke, seed, enc, info, flipped(sealed)));
  }
});

test("both halves of a signature must hold", async () => {
  const digest = new Uint8Array(64).fill(5);
  const context = utf8("context");
  for (const { signature: scheme } of ALL) {
    const seed = scheme.freshSeed();
    const open = await scheme.publicOf(seed);
    const signature = await scheme.sign(seed, context, digest);
    assert.equal(signature.length, scheme.signatureLength);
    assert.equal(await scheme.verify(open, context, digest, signature), true);
    assert.equal(await scheme.verify(open, utf8("other"), digest, signature), false);
    assert.equal(await scheme.verify(open, context, new Uint8Array(64), signature), false);
    // The first byte belongs to ML-DSA and the last to the classical half, if any.
    for (const at of [0, signature.length - 1]) {
      const changed = copyOf(signature);
      changed[at] = (changed[at] ?? 0) ^ 1;
      assert.equal(await scheme.verify(open, context, digest, changed), false);
    }
  }
});

test("the signed message has the bytes of section 6", () => {
  const digest = new Uint8Array(64).fill(0xd5);
  const message = ({ signature }: SuiteParts) =>
    Buffer.from(signature.message(utf8("ctx"), digest)).toString("latin1");
  const composite = (label: string) => `CompositeAlgorithmSignatures2025${label}\x03ctx${"\xd5".repeat(64)}`;
  assert.equal(message(HYBRID_X25519), composite("COMPSIG-MLDSA65-Ed25519-SHA512"));
  assert.equal(message(HYBRID_P384), composite("COMPSIG-MLDSA87-ECDSA-P384-SHA512"));
  assert.equal(message(PURE_1024), `hybrid-file-crypto/v0 pure-1024${"\xd5".repeat(64)}`);
});

test("the high twin of an ECDSA signature is refused", () => {
  const order = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const numbers = (r: bigint, s: bigint) => hex([r, s].map((n) => n.toString(16).padStart(96, "0")).join(""));
  const secret = new Uint8Array(48).fill(3);
  const open = ecdsaP384.publicOf(secret);
  const message = utf8("message");
  for (let round = 0; round < 40; round++) {
    const signature = ecdsaP384.sign(secret, message);
    assert.ok(isLowEcdsa(signature));
    assert.ok(ecdsaP384.verify(open, message, signature));
    const [r, s] = [signature.subarray(0, 48), signature.subarray(48)].map((part) => BigInt(`0x${toHex(part)}`));
    assert.equal(ecdsaP384.verify(open, message, numbers(r ?? 0n, order - (s ?? 0n))), false);
  }
  const half = (order - 1n) / 2n;
  assert.equal(isLowEcdsa(numbers(1n, half)), true);
  assert.equal(isLowEcdsa(numbers(order - 1n, 1n)), true);
  for (const [r, s] of [[1n, half + 1n], [0n, 1n], [1n, 0n], [order, 1n]] as const) {
    assert.equal(isLowEcdsa(numbers(r, s)), false);
  }
});
