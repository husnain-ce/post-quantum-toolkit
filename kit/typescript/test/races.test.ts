// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import * as hfc from "../src/api.ts";
import { deriveFileKeys, recipientInfo } from "../src/envelope/file-keys.ts";
import { readStructure } from "../src/envelope/info.ts";
import { recordAt } from "../src/format/index.ts";
import { unwrapFileKey } from "../src/keys/index.ts";
import { toHex } from "../src/shared/bytes.ts";
import { NOW, open, pattern, refused, same, seal, setup } from "./helpers.ts";

test("200 files made at once share nothing", async () => {
  for (const suite of hfc.SUITE_NAMES) {
    const one = await setup(suite, false);
    const plaintext = pattern(65537);
    const files = await Promise.all(Array.from({ length: 200 }, () => seal(one, plaintext)));
    const seen = { fileKey: new Set(), enc: new Set(), tag: new Set(), nonce: new Set() };
    for (const file of files) {
      const { header, headerBytes, tag, records, suite: parts } = readStructure(file, plaintext.length);
      const [entry] = header.entries;
      assert.ok(entry);
      const fileKey = await unwrapFileKey(one.key, recipientInfo(parts, entry.recipientId), entry.enc, entry.wrapped);
      assert.equal(toHex(deriveFileKeys(parts, fileKey, headerBytes).tag), toHex(tag));
      seen.fileKey.add(toHex(fileKey));
      seen.enc.add(toHex(entry.enc));
      seen.tag.add(toHex(tag));
      for (const index of [0, 1]) seen.nonce.add(toHex(recordAt(records, index).nonce));
    }
    assert.equal(seen.fileKey.size, 200);
    assert.equal(seen.enc.size, 200);
    assert.equal(seen.tag.size, 200);
    assert.equal(seen.nonce.size, 400);
    const opened = await Promise.all(files.map((file) => open(one, file)));
    assert.ok(opened.every((result) => same(result.plaintext, plaintext)));
  }
});

test("different files at once do not mix", async () => {
  const setups = await Promise.all(hfc.SUITE_NAMES.map((suite) => setup(suite, true)));
  await Promise.all(
    Array.from({ length: 60 }, async (_, index) => {
      const one = setups[index % 3];
      assert.ok(one);
      const plaintext = pattern(1000 + index);
      assert.ok(same((await open(one, await seal(one, plaintext))).plaintext, plaintext));
    }),
  );
});

function windowOf(data: Uint8Array | string) {
  const bytes = typeof data === "string" ? Buffer.from(data) : data;
  return Buffer.concat([Buffer.alloc(7, 255), bytes, Buffer.alloc(3, 255)]).subarray(7, -3);
}

test("only the given window is read, even when the caller immediately reuses it", async () => {
  for (const suite of hfc.SUITE_NAMES) {
    const { key, signer, policy, purpose } = await setup(suite, true);
    assert.ok(signer);
    const plain = windowOf(pattern(70000));
    const recipients = [await hfc.parseEncryptionKey(windowOf(key.publicKey.toString()))];
    const signingKey = await hfc.parseSigningKey(windowOf(signer.exportSecretText()));
    const options = { policy: hfc.parsePolicy(windowOf(policy.toString())), purpose, recipients, signingKey, now: NOW };
    const sealing = hfc.seal(plain, options);
    plain.fill(0);
    recipients.length = 0;
    options.purpose = "other";

    const file = windowOf(await sealing);
    const view = new Uint8Array(file.buffer, file.byteOffset, file.length);
    assert.deepEqual(hfc.inspect(view), hfc.inspect(new Uint8Array(file)));
    const trustedSigners = [await hfc.parseVerificationKey(windowOf(signer.publicKey.toString()))];
    const parsed = await hfc.parseDecryptionKey(windowOf(key.exportSecretText()));
    const opening = hfc.open(view, { policy, purpose, key: parsed, trustedSigners, now: NOW });
    file.fill(0);
    trustedSigners.length = 0;
    const opened = await opening;
    assert.ok(same(opened.plaintext, pattern(70000)));
    assert.deepEqual(opened.header.recipientIds, [key.id]);
  }
});

test("an out of bounds or detached view is not an empty plaintext", async () => {
  const one = await setup("pure-1024", false);
  const store = new ArrayBuffer(8, { maxByteLength: 8 });
  const view = new Uint8Array(store, 4, 4);
  store.resize(2);
  await refused("bad-argument", seal(one, view));
  store.transfer();
  await refused("bad-argument", open(one, view));
});
