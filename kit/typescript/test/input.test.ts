// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import * as hfc from "../src/api.ts";
import { COMMANDS } from "../src/cli/commands.ts";
import { read, readChunks } from "../src/cli/files.ts";
import { setup } from "./helpers.ts";

const folder = mkdtempSync(join(tmpdir(), "hfc-input-"));
after(() => rmSync(folder, { recursive: true }));

test("read stops after the first excess byte, even at a chunk boundary", async () => {
  const path = join(folder, "content");
  for (const size of [1, 65536, 65537, 1 << 20]) {
    const data = Buffer.alloc(size, 13);
    writeFileSync(path, data);
    assert.deepEqual(Buffer.from(await read(path, size)), data);
    await assert.rejects(read(path, size - 1), /over the limit/);
  }
});

test("key and policy files have a separate read limit", async () => {
  const path = join(folder, "large");
  const input = join(folder, "empty");
  writeFileSync(path, Buffer.alloc((1 << 20) + 1));
  writeFileSync(input, "");
  const policy = join(folder, "policy");
  writeFileSync(policy, hfc.newPolicy([{ name: "p", suite: "pure-1024", signed: false }]).toString());
  const args = ["--purpose", "p", "--in", input, "--out", join(folder, "out"), "--key", path];
  for (const file of [path, policy]) {
    await assert.rejects(COMMANDS.get("open")!([...args, "--policy", file]), /1 MiB/);
  }
});

test("a source without EOF consumes only one extra byte across short reads", async () => {
  let count = 0;
  const source = {
    async read(buffer: Buffer, _offset: number, length: number) {
      const bytesRead = Math.min(length, 99);
      count += bytesRead;
      assert.ok(count <= 65538);
      return { buffer, bytesRead };
    },
  };
  await assert.rejects(readChunks(source, 65537), /over the limit/);
  assert.equal(count, 65538);
});

test("milliseconds are refused, because a file from the future would look old", async () => {
  const { policy, purpose, key } = await setup("hybrid-x25519", false);
  const seal = (now: number) => hfc.seal(new Uint8Array(1), { policy, purpose, recipients: [key.publicKey], now });
  const refused = { kind: "bad-argument" };
  const file = await seal(1);
  await assert.rejects(seal(Date.now()), refused);
  await assert.rejects(hfc.open(file, { policy, purpose, key, now: Date.now() }), refused);
  assert.ok(await seal(253_402_300_799));
});

test("file limit includes record overhead and the header allowance", () => {
  assert.equal(hfc.fileLimit(), (256 << 20) + 4096 * 28 + 131072);
  assert.equal(hfc.fileLimit(0), 28 + 131072);
  assert.throws(() => hfc.fileLimit(-1), { kind: "bad-argument" });
});

test("the command recommends the library for larger content", async () => {
  const { explain } = await import("../src/cli/commands.ts");
  const { tooLarge } = await import("../src/envelope/arguments.ts");
  assert.match(explain(tooLarge(1)), /256 MiB.*library/);
  assert.doesNotMatch(explain(tooLarge(1)), /maxPlaintext/);
});

test("an explicit zero permits only empty plaintext", async () => {
  const key = await hfc.generateDecryptionKey("pure-1024");
  const policy = hfc.newPolicy([{ name: "p", suite: "pure-1024", signed: false }]);
  const options = { policy, key, purpose: "p", recipients: [key.publicKey] };
  const emptyOnly = { ...options, maxPlaintext: 0 };
  const empty = await hfc.seal(new Uint8Array(), emptyOnly);
  assert.equal((await hfc.open(empty, emptyOnly)).plaintext.length, 0);
  const one = new Uint8Array(1);
  await assert.rejects(hfc.seal(one, emptyOnly), { kind: "too-large" });
  await assert.rejects(hfc.open(await hfc.seal(one, options), emptyOnly), { kind: "too-large" });
});
