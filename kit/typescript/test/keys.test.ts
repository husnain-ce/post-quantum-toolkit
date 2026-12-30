// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import * as hfc from "../src/api.ts";
import { encodeKey } from "../src/keys/text.ts";
import { toHex } from "../src/shared/bytes.ts";
import { p384, x25519 } from "../src/suites/curves.ts";
import { sha256, suiteByName } from "../src/suites/index.ts";
import type { Suite } from "../src/suites/index.ts";
import { hex, refused } from "./helpers.ts";

const P384_ORDER = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const suiteOf = (name: string) => suiteByName(name) as Suite;
const dataOf = (text: string) => text.split(".")[3] ?? "";
const bytesOf = (text: string) => new Uint8Array(Buffer.from(dataOf(text), "base64url")).slice(0, -4);

test("keys survive the way through text", async () => {
  for (const suite of hfc.SUITE_NAMES) {
    const key = await hfc.generateDecryptionKey(suite);
    const again = await hfc.parseDecryptionKey(key.exportSecretText());
    assert.equal(again.id, key.id);
    assert.equal(again.exportSecretText(), key.exportSecretText());
    assert.equal((await hfc.parseEncryptionKey(key.publicKey.toString())).id, key.id);

    const signer = await hfc.generateSigningKey(suite);
    assert.equal((await hfc.parseSigningKey(signer.exportSecretText())).id, signer.id);
    assert.equal((await hfc.parseVerificationKey(JSON.parse(JSON.stringify(signer.publicKey)))).id, signer.id);
    assert.notEqual(signer.id, key.id);
  }
  await refused("bad-argument", hfc.generateDecryptionKey("toString" as hfc.SuiteName));
});

test("lengths are those of the table in section 2", async () => {
  const lengths = {
    "hybrid-x25519": [32, 1216, 64, 1984],
    "hybrid-p384": [32, 1665, 80, 2689],
    "pure-1024": [64, 1568, 32, 2592],
  };
  for (const suite of hfc.SUITE_NAMES) {
    const key = await hfc.generateDecryptionKey(suite);
    const signer = await hfc.generateSigningKey(suite);
    const texts = [key.exportSecretText(), `${key.publicKey}`, signer.exportSecretText(), `${signer.publicKey}`];
    assert.deepEqual(
      texts.map((text) => bytesOf(text).length),
      lengths[suite],
    );
  }
});

test("a key file may have comments, empty lines and CR LF", async () => {
  const { publicKey, id } = await hfc.generateDecryptionKey("hybrid-x25519");
  for (const file of [`${publicKey}\n`, `# mine\n\n${publicKey}\n#\n`, `# mine\r\n\r\n${publicKey}\r\n`]) {
    assert.equal((await hfc.parseEncryptionKey(file)).id, id);
    assert.equal((await hfc.parseEncryptionKey(Buffer.from(file))).id, id);
  }
  const broken: Record<string, string | Uint8Array> = {
    "no key": "# nothing\n",
    "two keys": `${publicKey}\n${publicKey}\n`,
    "space before": ` ${publicKey}`,
    "space after": `${publicKey} \n`,
    "CR without LF": `${publicKey}\r`,
    "two CR": `${publicKey}\r\r\n`,
    "CR inside a comment": `#a\rb\n${publicKey}\n`,
    "comment on the same line": `${publicKey} # mine\n`,
    "byte order mark": `\ufeff${publicKey}`,
    "not UTF-8": Buffer.concat([Buffer.from([0x23, 0xff, 0x0a]), Buffer.from(`${publicKey}`)]),
  };
  for (const [name, file] of Object.entries(broken)) await refused("bad-key", hfc.parseEncryptionKey(file), name);
  await refused("bad-argument", hfc.parseEncryptionKey(5 as unknown as string));
});

test("damaged key text is refused", async () => {
  const key = await hfc.generateDecryptionKey("hybrid-x25519");
  const text = key.exportSecretText();
  const data = dataOf(text);

  // The 1220 bytes including the check leave two unused bits in the last character.
  const open = `${key.publicKey}`;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const stray = open.slice(0, -1) + alphabet[alphabet.indexOf(open.at(-1) ?? "") + 1];
  await refused("bad-key", hfc.parseEncryptionKey(stray), "stray bits");

  const broken: Record<string, string> = {
    empty: "",
    padding: `${text}=`,
    "space inside": text.replace(data, `${data.slice(0, 9)} ${data.slice(9)}`),
    "standard base64": text.replace(data, `+/${data.slice(2)}`),
    "one character changed": text.replace(data, (data[0] === "A" ? "B" : "A") + data.slice(1)),
    "one character less": text.slice(0, -1),
    "other prefix": text.replace("hfc0", "hfc1"),
    "suite of another key": text.replace("hybrid-x25519", "hybrid-p384"),
    "unknown suite": text.replace("hybrid-x25519", "constructor"),
    "unknown kind": text.replace("secret-decryption", "secret"),
    "fifth part": `${text}.`,
    "no data": text.replace(data, ""),
  };
  for (const [name, value] of Object.entries(broken)) {
    const message = await refused("bad-key", hfc.parseDecryptionKey(value), name);
    assert.ok(!message.includes(data.slice(0, 8)), "the message quotes the key");
  }
  await refused("bad-key", hfc.parseSigningKey(text), "another kind of key");
  const wrongLength = encodeKey("secret-decryption", suiteOf("hybrid-x25519"), new Uint8Array(33));
  await refused("bad-key", hfc.parseDecryptionKey(wrongLength), "33 bytes with a good check");
});

test("an ML-KEM key with a coefficient of 3329 or more is refused", async () => {
  for (const suite of hfc.SUITE_NAMES) {
    const good = bytesOf(`${(await hfc.generateDecryptionKey(suite)).publicKey}`);
    const end = suite === "hybrid-x25519" ? 1152 : 1536;
    const at = (index: number) => good[index] ?? 0;
    const parse = (values: number[], index: number) => {
      const key = good.slice();
      key.set(values, index);
      return hfc.parseEncryptionKey(encodeKey("public-encryption", suiteOf(suite), key));
    };
    // Two coefficients of 12 bits share three bytes. Change the very first or last one.
    const first = (value: number) => parse([value & 0xff, (at(1) & 0xf0) | (value >> 8)], 0);
    const last = (value: number) => parse([(at(end - 2) & 0x0f) | ((value & 0x0f) << 4), value >> 4], end - 2);
    for (const change of [first, last]) {
      assert.ok(await change(3328));
      for (const value of [3329, 4095]) await refused("bad-key", change(value), `${suite} ${value}`);
    }
  }
});

test("an X25519 key must be below 2^255 - 19", async () => {
  const suite = suiteOf("hybrid-x25519");
  const good = bytesOf(`${(await hfc.generateDecryptionKey(suite.name)).publicKey}`);
  const parse = (part: Uint8Array) => {
    const key = good.slice();
    key.set(part, 1184);
    return hfc.parseEncryptionKey(encodeKey("public-encryption", suite, key));
  };
  assert.ok(await parse(hex(`ec${"ff".repeat(30)}7f`)));
  for (const part of [hex(`ed${"ff".repeat(30)}7f`), hex(`09${"00".repeat(30)}80`), hex(`f6${"ff".repeat(30)}7f`)]) {
    await refused("bad-key", parse(part));
    assert.throws(() => x25519.agree(new Uint8Array(32).fill(1), part));
  }
});

test("a key exchange that gives zero fails when writing", async () => {
  const suite = suiteOf("hybrid-x25519");
  const key = bytesOf(`${(await hfc.generateDecryptionKey(suite.name)).publicKey}`);
  key.fill(0, 1184);
  const recipient = await hfc.parseEncryptionKey(encodeKey("public-encryption", suite, key));
  const policy = hfc.newPolicy([{ name: "a", suite: suite.name, signed: false }]);
  await refused("failed", hfc.seal(new Uint8Array(1), { policy, purpose: "a", recipients: [recipient] }));
  assert.throws(() => x25519.agree(new Uint8Array(32).fill(1), new Uint8Array(32)));
});

test("a P-384 key must be an uncompressed point on the curve", async () => {
  const suite = suiteOf("hybrid-p384");
  const open = `${(await hfc.generateDecryptionKey(suite.name)).publicKey}`;
  const signer = `${(await hfc.generateSigningKey(suite.name)).publicKey}`;
  const pairs = [
    ["public-encryption", bytesOf(open), hfc.parseEncryptionKey],
    ["public-verification", bytesOf(signer), hfc.parseVerificationKey],
  ] as const;
  for (const [kind, key, parse] of pairs) {
    const y = key.at(-1) ?? 0;
    // The point is the last 97 bytes, and its form is the first of them.
    const change = (fromEnd: number, value: number) => {
      const copy = key.slice();
      copy[copy.length - fromEnd] = value;
      return parse(encodeKey(kind, suite, copy));
    };
    assert.ok(await change(97, 4));
    await refused("bad-key", change(1, y ^ 1), "off the curve");
    await refused("bad-key", change(97, 6 + (y & 1)), "hybrid encoding");
    await refused("bad-key", change(97, 0), "infinity");
  }
});

test("a P-384 secret must be from 1 to the order minus 1", async () => {
  const order = BigInt(`0x${P384_ORDER}`);
  const parse = (value: bigint) => {
    const seed = hex("11".repeat(32) + value.toString(16).padStart(96, "0"));
    return hfc.parseSigningKey(encodeKey("secret-signing", suiteOf("hybrid-p384"), seed));
  };
  assert.ok(await parse(1n));
  assert.ok(await parse(order - 1n));
  for (const value of [0n, order, order + 1n, 2n ** 384n - 1n]) await refused("bad-key", parse(value));
  assert.equal(p384.isSecret(hex(P384_ORDER)), false);
});

test("an identifier is the hash that section 3.3 says", async () => {
  const { publicKey, id } = await hfc.generateSigningKey("pure-1024");
  const text = Buffer.from("hybrid-file-crypto/v0 signer\x00\x03", "latin1");
  assert.equal(Buffer.from(sha256(text, bytesOf(`${publicKey}`))).toString("hex"), id);
});

test("the writer starts wraps in ID order even when given the reverse order", async () => {
  const suite = suiteOf("pure-1024");
  const calls: string[] = [];
  const observed: Suite = {
    ...suite,
    wrap(key, info, fileKey) {
      calls.push(toHex(info.subarray(-32)));
      return suite.wrap(key, info, fileKey);
    },
  };
  const keys = await Promise.all([0, 1].map(async () => {
    const key = await hfc.generateDecryptionKey(suite.name);
    return hfc.EncryptionKey.from(observed, bytesOf(key.publicKey.toString()));
  }));
  const recipients = keys.sort((a, b) => a.id < b.id ? 1 : -1);
  const policy = hfc.newPolicy([{ name: "a", suite: suite.name, signed: false }]);
  await hfc.seal(new Uint8Array(), { policy, purpose: "a", recipients });
  assert.deepEqual(calls, recipients.map((key) => key.id).reverse());
});
