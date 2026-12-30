// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as hfc from "../src/api.ts";
import { setup } from "./helpers.ts";

test("seal error order for single faults and all compatible pairs", async () => {
  const cases: [string, string, string][] = JSON.parse(
    readFileSync(new URL("../../vectors/seal-errors.json", import.meta.url), "utf8"),
  );
  assert.equal(cases.length, 126);
  const base = await setup("pure-1024", true);
  const other = await setup("hybrid-x25519", true);
  const plain = await setup("pure-1024", false);
  const many = await Promise.all(Array.from({ length: 65 }, async () =>
    (await hfc.generateDecryptionKey("pure-1024")).publicKey));
  const mismatches = [];
  for (const [first, second, kind] of cases) {
    const faults = new Set([first, second]);
    const has = (name: string) => faults.has(name);
    const recipients: unknown[] = has("none") ? [] : has("many") ? [...many] : [base.key.publicKey];
    if (has("recipient-suite")) recipients[0] = other.key.publicKey;
    if (has("duplicate")) recipients.push(recipients[0]);
    if (has("bad-recipient")) recipients.push(null);
    const options = {
      policy: has("policy") ? null : has("extra") ? plain.policy : base.policy,
      purpose: has("purpose") ? "unknown" : base.purpose,
      now: has("time-low") ? 0 : has("time-high") ? 253_402_300_800 : 1,
      maxPlaintext: has("limit-low") ? -1 : has("limit-high") ? 2 ** 32 + 1 : 1,
      recipients,
      signingKey: has("bad-signer") ? null : has("missing") ? undefined : has("signer-suite") ? other.signer : base.signer,
    };
    const got = await hfc.seal(new Uint8Array(has("size") ? 2 : 1), options as hfc.SealOptions)
      .then(() => "ok", (error: unknown) => error instanceof hfc.HybridFileError ? error.kind : "unexpected error");
    if (got !== kind) mismatches.push({ first, second, kind, got });
  }
  assert.deepEqual(mismatches, []);
});
