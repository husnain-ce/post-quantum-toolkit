// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as hfc from "../src/api.ts";
import type { ErrorKind, SuiteName } from "../src/api.ts";
import { SIGNATURE_CONTEXT, deriveFileKeys, recipientInfo } from "../src/envelope/file-keys.ts";
import { unwrapFileKey } from "../src/keys/index.ts";
import { toHex } from "../src/shared/bytes.ts";
import { suiteByName } from "../src/suites/index.ts";
import type { Suite } from "../src/suites/index.ts";
import { HYBRID_P384, HYBRID_X25519, PURE_1024 } from "../src/suites/parts.ts";
import { hex, refused } from "./helpers.ts";

interface KeyCase {
  readonly id: string;
  readonly text: string;
  readonly valid: boolean;
  readonly kind: "public-encryption" | "public-verification" | "secret-decryption" | "secret-signing";
  readonly suite: SuiteName;
  readonly key_id: string;
  readonly public?: string;
}

interface OpenCase {
  readonly id: string;
  readonly file: string;
  readonly key: string;
  readonly policy: string;
  readonly purpose: string;
  readonly signers: readonly string[];
  readonly now: number;
  readonly max_plaintext?: number;
  readonly result: "ok" | ErrorKind;
  readonly plaintext_length?: number;
  readonly plaintext_sha256?: string;
}

type DeriveCase = { readonly id: string; readonly suite: SuiteName } & (
  | Record<"file_key" | "header" | "header_key" | "tag" | "payload_key", string> & { readonly kind: "file-keys" }
  | Record<"key" | "enc" | "wrapped" | "file_key", string> & { readonly kind: "unwrap" }
  | Record<"body_sha512" | "message", string> & { readonly kind: "signed-message" }
);

interface Vectors {
  readonly format: string;
  readonly keys: Readonly<Record<string, string>>;
  readonly policies: Readonly<Record<string, string>>;
  readonly key_cases: readonly KeyCase[];
  readonly policy_cases: readonly { readonly id: string; readonly text: string; readonly valid: boolean }[];
  readonly derive_cases: readonly DeriveCase[];
  readonly open_cases: readonly OpenCase[];
}

// Missing vectors are a failure and not a reason to skip.
const path = process.env["HFC_VECTORS"] ?? new URL("../../vectors/vectors.json", import.meta.url);
const vectors: Vectors = JSON.parse(readFileSync(path, "utf8"));

const PARSERS = {
  "public-encryption": hfc.parseEncryptionKey,
  "public-verification": hfc.parseVerificationKey,
  "secret-decryption": hfc.parseDecryptionKey,
  "secret-signing": hfc.parseSigningKey,
};
const SIGNATURES = {
  "hybrid-x25519": HYBRID_X25519.signature,
  "hybrid-p384": HYBRID_P384.signature,
  "pure-1024": PURE_1024.signature,
};

/** Runs every case before it fails, so that one report names all disagreements. */
async function runAll<T extends { readonly id: string }>(
  cases: readonly T[],
  check: (item: T) => Promise<void> | void,
): Promise<void> {
  assert.ok(cases.length > 0);
  const problems: string[] = [];
  for (const item of cases) {
    try {
      await check(item);
    } catch (error) {
      problems.push(`${item.id}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  assert.deepEqual(problems, []);
}

test("the vectors are for this format", () => {
  assert.equal(vectors.format, "hybrid-file-crypto/v0 vectors");
});

test("key cases", () =>
  runAll(vectors.key_cases, async (item) => {
    if (!item.valid) {
      for (const parse of Object.values(PARSERS)) await refused("bad-key", parse(item.text), item.id);
      return;
    }
    const key = await PARSERS[item.kind](item.text);
    assert.equal(key.suite, item.suite);
    assert.equal(key.id, item.key_id);
    if ("publicKey" in key) assert.equal(`${key.publicKey}`, item.public);
    for (const [kind, parse] of Object.entries(PARSERS)) {
      if (kind !== item.kind) await refused("bad-key", parse(item.text), kind);
    }
  }));

test("policy cases", () =>
  runAll(vectors.policy_cases, async ({ id, text, valid }) => {
    if (valid) hfc.parsePolicy(text);
    else await refused("bad-policy", () => hfc.parsePolicy(text), id);
  }));

test("values between the steps", () =>
  runAll(vectors.derive_cases, async (item) => {
    const suite = suiteByName(item.suite) as Suite;
    if (item.kind === "file-keys") {
      const keys = deriveFileKeys(suite, hex(item.file_key), hex(item.header));
      assert.equal(toHex(keys.headerKey), item.header_key);
      assert.equal(toHex(keys.tag), item.tag);
      assert.equal(toHex(keys.payloadKey), item.payload_key);
    } else if (item.kind === "unwrap") {
      const key = await hfc.parseDecryptionKey(vectors.keys[item.key] ?? "");
      const info = recipientInfo(suite, hex(key.id));
      assert.equal(toHex(await unwrapFileKey(key, info, hex(item.enc), hex(item.wrapped))), item.file_key);
    } else {
      assert.equal(item.kind, "signed-message");
      const message = SIGNATURES[item.suite].message(SIGNATURE_CONTEXT, hex(item.body_sha512));
      assert.equal(toHex(message), item.message);
    }
  }));

test("open cases", () =>
  runAll(vectors.open_cases, async (item) => {
    // Reading the keys belongs to the case: one of them has a key that must be refused.
    const run = async () => hfc.open(Buffer.from(item.file, "base64"), {
      policy: hfc.parsePolicy(vectors.policies[item.policy] ?? ""),
      purpose: item.purpose,
      key: await hfc.parseDecryptionKey(vectors.keys[item.key] ?? ""),
      trustedSigners: await Promise.all(
        item.signers.map((name) => hfc.parseVerificationKey(vectors.keys[name] ?? "")),
      ),
      now: item.now,
      maxPlaintext: item.max_plaintext,
    });
    if (item.result !== "ok") {
      await refused(item.result, run(), item.id);
      return;
    }
    const { plaintext } = await run();
    assert.equal(plaintext.length, item.plaintext_length);
    assert.equal(createHash("sha256").update(plaintext).digest("hex"), item.plaintext_sha256);
  }));
