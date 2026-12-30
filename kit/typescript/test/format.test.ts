// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import { inspect } from "../src/api.ts";
import { associatedData, encodeHeader, fileLimit, parseFile } from "../src/format/index.ts";
import type { Header } from "../src/format/index.ts";
import { plaintextLengthOf } from "../src/format/records.ts";
import { concat, toHex, u64 } from "../src/shared/bytes.ts";
import { refused } from "./helpers.ts";

// Short invented lengths, which also shows that the parser knows no suite.
const LENGTHS = { enc: 5, tag: 4, signature: 6 };
const entry = (first: number) => ({
  recipientId: new Uint8Array(32).fill(first),
  enc: new Uint8Array(5),
  wrapped: new Uint8Array(48),
});
const HEADER: Header = {
  suite: 1,
  policyId: new Uint8Array(32).fill(9),
  policyVersion: 3,
  time: 5,
  purpose: "a.b",
  signerId: undefined,
  entries: [entry(1), entry(2)],
};
const file = (header: Partial<Header>, records = 28) =>
  concat(
    encodeHeader({ ...HEADER, ...header }),
    new Uint8Array(LENGTHS.tag + records + (header.signerId ? LENGTHS.signature : 0)),
  );
const parse = (bytes: Uint8Array) => parseFile(bytes, (suite) => (suite === 1 ? LENGTHS : undefined));

test("a header has the bytes of the specification", () => {
  const small = encodeHeader({ ...HEADER, signerId: new Uint8Array(32).fill(7), entries: [entry(1)] });
  const expected = [
    "484643",
    "00",
    "0001",
    "09".repeat(32),
    "0000000000000003",
    "0000000000000005",
    "03612e62",
    "01",
    "07".repeat(32),
    "0001",
    "01".repeat(32),
    "00".repeat(5),
    "00".repeat(48),
  ];
  assert.equal(toHex(small), expected.join(""));
  assert.equal(toHex(associatedData(258, true)), "000000000000010201");
  assert.equal(toHex(associatedData(0, false)), "000000000000000000");
});

test("what was written is read back", () => {
  for (const signerId of [undefined, new Uint8Array(32).fill(7)]) {
    const bytes = file({ signerId }, 65564 + 29);
    const parsed = parse(bytes);
    assert.deepEqual(parsed.header, { ...HEADER, signerId });
    assert.equal(parsed.plaintextLength, 65537);
    assert.equal(parsed.records.length, 65564 + 29);
    assert.equal(parsed.signature?.length, signerId && LENGTHS.signature);
    assert.equal(parsed.body.length + (parsed.signature?.length ?? 0), bytes.length);
  }
});

test("every broken field is refused", async () => {
  const good = file({});
  assert.equal(parse(good).plaintextLength, 0);
  const changed = (at: number, ...values: number[]) => {
    const copy = good.slice();
    copy.set(values, at);
    return copy;
  };
  const cases: Record<string, Uint8Array> = {
    empty: new Uint8Array(0),
    magic: changed(0, 0x68),
    version: changed(3, 1),
    "suite 0": changed(4, 0, 0),
    "suite 257": changed(4, 1, 1),
    "policy version 0": changed(38, 0, 0, 0, 0, 0, 0, 0, 0),
    "policy version 2^53": changed(38, 0, 0x20, 0, 0, 0, 0, 0, 0),
    "time 0": changed(46, 0, 0, 0, 0, 0, 0, 0, 0),
    "time 2^64 - 1": changed(46, 255, 255, 255, 255, 255, 255, 255, 255),
    "empty purpose": file({ purpose: "" }),
    "long purpose": file({ purpose: "a".repeat(64) }),
    "purpose with a capital": file({ purpose: "Ab" }),
    "purpose with a line break": file({ purpose: "ab\n" }),
    "purpose that starts with a dot": file({ purpose: ".a" }),
    "purpose outside ASCII": file({ purpose: "é" }),
    "signed byte 2": changed(58, 2),
    "no recipients": file({ entries: [] }),
    "65 recipients": file({ entries: Array.from({ length: 65 }, (_, index) => entry(index)) }),
    "recipient twice": file({ entries: [entry(1), entry(1)] }),
    "falling recipients": file({ entries: [entry(2), entry(1)] }),
    "record of 27 bytes": file({}, 27),
    "second record without content": file({}, 65564 + 28),
    "no records": file({}, 0),
  };
  for (const [name, bytes] of Object.entries(cases)) await refused("bad-file", () => parse(bytes), name);
});

test("numbers up to 2^53 - 1 are exact", () => {
  const { header } = parse(file({ time: Number.MAX_SAFE_INTEGER, policyVersion: Number.MAX_SAFE_INTEGER - 1 }));
  assert.equal(header.time, 2 ** 53 - 1);
  assert.equal(header.policyVersion, 2 ** 53 - 2);
  assert.equal(toHex(u64(2 ** 53 - 1)), "001fffffffffffff");
});

test("a file with one empty record may be cut nowhere", async () => {
  const bytes = file({ signerId: new Uint8Array(32) });
  for (let length = 0; length < bytes.length; length++) {
    await refused("bad-file", () => parse(bytes.subarray(0, length)), `${length} bytes`);
  }
});

test("record arithmetic at its edges", () => {
  assert.equal(plaintextLengthOf(28), 0);
  assert.equal(plaintextLengthOf(65564), 65536);
  assert.equal(plaintextLengthOf(65564 + 29), 65537);
  assert.equal(plaintextLengthOf(65564 * 65536), 2 ** 32);
  assert.equal(plaintextLengthOf(65564 * 65536 + 29), undefined);
  assert.equal(plaintextLengthOf(-1), undefined);
  assert.equal(fileLimit(0), 28 + 131072);
  assert.equal(fileLimit(65537), 65537 + 56 + 131072);
});

test("inspect refuses what is not a file", async () => {
  await refused("bad-file", () => inspect(Buffer.from("HFC")));
  await refused("bad-argument", () => inspect("HFC" as unknown as Uint8Array));
});
