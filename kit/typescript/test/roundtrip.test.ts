// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import * as hfc from "../src/api.ts";
import { readLimit } from "../src/envelope/arguments.ts";
import { COMBINATIONS, NOW, open, pattern, refused, same, seal, setup } from "./helpers.ts";

const LENGTHS = [0, 1, 65535, 65536, 65537, 200000];

for (const { suite, signed } of COMBINATIONS) {
  for (const count of [1, 2, 64]) {
    test(`round trip, ${suite}, ${signed ? "signed" : "unsigned"}, recipients: ${count}`, async () => {
      const outsider = await setup(suite, signed);
      const { policy, purpose, signer } = outsider;
      const keys = await Promise.all(Array.from({ length: count }, () => hfc.generateDecryptionKey(suite)));
      const recipients = Object.freeze(keys.map((key) => key.publicKey));
      const options = { policy, purpose, recipients, signingKey: signer, now: NOW };
      if (count === 64) {
        const tooMany = [...recipients, outsider.key.publicKey];
        await refused("bad-argument", hfc.seal(new Uint8Array(), { ...options, recipients: tooMany }));
      }
      const fields = {
        suite, purpose, policyId: policy.id, policyVersion: 1, time: NOW,
        signerId: signer?.id, recipientIds: keys.map((key) => key.id).sort(),
      };
      for (const length of LENGTHS) {
        const plaintext = pattern(length);
        const file = await hfc.seal(plaintext, options);
        assert.deepEqual(hfc.inspect(file), { ...fields, verified: false });
        await refused("no-key", open(outsider, file));
        for (const key of keys) {
          const opened = await open({ ...outsider, key }, file);
          assert.ok(same(opened.plaintext, plaintext), `${length} bytes`);
          assert.deepEqual(opened.header, { ...fields, verified: true });
        }
      }
    });
  }
}

test("the clock is used when no time is given", async () => {
  const { policy, purpose, key } = await setup("hybrid-x25519", false);
  const before = Math.floor(Date.now() / 1000);
  const file = await hfc.seal(pattern(3), { policy, purpose, recipients: [key.publicKey] });
  const { header } = await hfc.open(file, { policy, purpose, key });
  assert.ok(header.time >= before && header.time <= Date.now() / 1000);
});

test("the writer refuses wrong arguments", async () => {
  const signed = await setup("hybrid-x25519", true);
  const unsigned = await setup("hybrid-x25519", false);
  const other = await setup("pure-1024", true);
  const options = {
    policy: signed.policy,
    purpose: "test",
    recipients: [signed.key.publicKey],
    signingKey: signed.signer,
    now: NOW,
  };
  const attempt = (change: object, plaintext: unknown = pattern(10)) =>
    hfc.seal(plaintext as Uint8Array, { ...options, ...change });
  await refused("not-allowed", attempt({ purpose: "other" }));
  await refused("too-large", attempt({ maxPlaintext: 9 }));
  assert.ok(await attempt({ maxPlaintext: 10 }));
  const wrong: Record<string, object> = {
    "no recipients": { recipients: [] },
    "hole in recipient list": { recipients: Array(1) },
    "recipient twice": { recipients: [signed.key.publicKey, signed.key.publicKey] },
    "recipient of another suite": { recipients: [other.key.publicKey] },
    "verification key as recipient": { recipients: [signed.signer?.publicKey] },
    "secret key as recipient": { recipients: [signed.key] },
    "recipients not a list": { recipients: signed.key.publicKey },
    "no signing key": { signingKey: undefined },
    "signing key of another suite": { signingKey: other.signer },
    "decryption key as signing key": { signingKey: signed.key },
    "signing key where the policy says no": { policy: unsigned.policy },
    "policy as text": { policy: signed.policy.toString() },
    "purpose not a string": { purpose: 5 },
    "time 0": { now: 0 },
    "null time": { now: null },
    "null limit": { maxPlaintext: null },
    "time with a fraction": { now: 1.5 },
    "time not a number": { now: Number.NaN },
    "time over 2^53 - 1": { now: 2 ** 53 },
    "negative limit": { maxPlaintext: -1 },
    "limit over 4 GiB": { maxPlaintext: 2 ** 32 + 1 },
  };
  for (const [name, change] of Object.entries(wrong)) await refused("bad-argument", attempt(change), name);
  await refused("bad-argument", attempt({}, "text"), "plaintext as text");
  await refused("bad-argument", attempt({}, new ArrayBuffer(3)), "plaintext as ArrayBuffer");
});

test("the reader rejects incomplete signer lists and explicit null options", async () => {
  const one = await setup("pure-1024", true);
  const file = await seal(one, pattern(1));
  for (const trustedSigners of [null, Array(1), [one.signer?.publicKey, ,]]) {
    await refused("bad-argument", hfc.open(file, { ...one, trustedSigners } as hfc.OpenOptions));
  }
  await refused("bad-argument", hfc.open(file, undefined as unknown as hfc.OpenOptions));
  await refused("bad-argument", hfc.seal(file, null as unknown as hfc.SealOptions));
});

test("the reader refuses what the policy or the signer list refuses", async () => {
  const one = await setup("hybrid-x25519", true);
  const file = await seal(one, pattern(10));
  const options = { policy: one.policy, purpose: "test", key: one.key, trustedSigners: [one.signer?.publicKey], now: NOW };
  const attempt = (change: object) => hfc.open(file, { ...options, ...change } as hfc.OpenOptions);
  const policy = (from: string, to: string) => hfc.parsePolicy(one.policy.toString().replace(from, to));
  assert.ok(await attempt({}));
  assert.ok(await attempt({ now: NOW - 300 }));
  const newer = policy("version 1", "version 2");
  assert.ok(await attempt({ policy: newer }));

  const stranger = await hfc.generateSigningKey("hybrid-x25519");
  const forbidden: Record<string, object> = {
    "clock 301 seconds behind": { now: NOW - 301 },
    "purpose not in the policy": { purpose: "other" },
    "another policy": { policy: policy(one.policy.id, "00".repeat(32)) },
    "unsigned wanted": { policy: policy("signed=yes", "signed=no"), trustedSigners: undefined },
    "suite not in read": { policy: policy("write=hybrid-x25519 read=hybrid-x25519", "write=pure-1024 read=pure-1024") },
    "policy too old": { policy: hfc.parsePolicy(one.policy.toString().replace("version 1", "version 2").replace("min-version=1", "min-version=2")) },
    "nobody trusted": { trustedSigners: undefined },
    "someone else trusted": { trustedSigners: [stranger.publicKey] },
  };
  for (const [name, change] of Object.entries(forbidden)) await refused("not-allowed", attempt(change), name);
  await refused("no-key", attempt({ key: await hfc.generateDecryptionKey("pure-1024") }));
  await refused("too-large", attempt({ maxPlaintext: 9 }));

  // Files that differ from the policy in the other direction.
  const unsigned = await seal({ ...one, policy: policy("signed=yes", "signed=no"), signer: undefined }, pattern(10));
  await refused("not-allowed", open(one, unsigned), "signed wanted");
  await refused("not-allowed", open(one, await seal({ ...one, policy: newer }, pattern(10))), "newer policy");
  const both = hfc.parsePolicy(`${one.policy}${one.policy.toString().split("\n")[3]?.replace("test", "second")}`);
  await refused("not-allowed", open({ ...one, policy: both, purpose: "second" }, file), "another purpose");
  await refused("bad-argument", attempt({ trustedSigners: [one.signer] }));
  await refused("bad-argument", attempt({ key: one.key.publicKey }));
});

test("trusted signers are refused where the policy checks none, before the file is read", async () => {
  const one = await setup("hybrid-x25519", false);
  const signer = await hfc.generateSigningKey("hybrid-x25519");
  const options = { policy: one.policy, purpose: "test", key: one.key, trustedSigners: [signer.publicKey], now: NOW };
  const good = await seal(one, pattern(10));
  const files = { good, broken: new Uint8Array(3), "too large": new Uint8Array(200000) };
  for (const [name, file] of Object.entries(files)) {
    await refused("bad-argument", hfc.open(file, { ...options, maxPlaintext: 10 }), name);
  }
  assert.ok(await hfc.open(good, { ...options, trustedSigners: [] }));
  // Without a rule for the purpose there is nothing to contradict, so the usual order holds.
  await refused("not-allowed", hfc.open(good, { ...options, purpose: "other" }));
  await refused("bad-file", hfc.open(new Uint8Array(3), { ...options, purpose: "other" }));
});

test("the size is checked before the structure", async () => {
  assert.equal(readLimit({}), 256 * 2 ** 20);
  assert.equal(readLimit({ maxPlaintext: 2 ** 32 }), 2 ** 32);
  const { policy, purpose, key } = await setup("pure-1024", false);
  const attempt = (length: number) =>
    hfc.open(new Uint8Array(length), { policy, purpose, key, now: NOW, maxPlaintext: 65537 });
  const limit = 65537 + 2 * 28 + 131072;
  await refused("bad-file", attempt(limit));
  await refused("too-large", attempt(limit + 1));
});

test("the policy is asked before the signature and the key", async () => {
  const one = await setup("hybrid-x25519", true);
  const file = await seal(one, pattern(10));
  file[file.length - 1] = (file.at(-1) ?? 0) ^ 1;
  await refused("not-allowed", hfc.open(file, { policy: one.policy, purpose: "other", key: one.key, now: NOW }));
  const key = await hfc.generateDecryptionKey("hybrid-x25519");
  await refused("failed", open({ ...one, key }, file));
  await refused("no-key", open({ ...one, key }, await seal(one, pattern(10))));
});
