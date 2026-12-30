// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import { newPolicy, parsePolicy } from "../src/api.ts";
import type { NewPurpose, SuiteName } from "../src/api.ts";
import { refused } from "./helpers.ts";

const ID = "0f".repeat(32);
const LINE = "purpose archive write=hybrid-x25519 read=hybrid-x25519,hybrid-p384 signed=yes min-version=1";
const START = `hfc0 policy\nid ${ID}\nversion 3\n`;
const GOOD = `${START}${LINE}\n`;
const purposes = (count: number) =>
  START + Array.from({ length: count }, (_, index) => LINE.replace("archive", `p${index}`)).join("\n");

test("the example of the specification", () => {
  const policy = parsePolicy(GOOD);
  assert.equal(policy.id, ID);
  assert.equal(policy.version, 3);
  assert.deepEqual(policy.purposes, ["archive"]);
  assert.deepEqual(policy.rule("archive"), {
    name: "archive",
    write: "hybrid-x25519",
    read: ["hybrid-x25519", "hybrid-p384"],
    signed: true,
    minVersion: 1,
  });
  assert.equal(policy.toString(), GOOD);
});

test("what may vary", () => {
  const accepted = {
    "no last LF": GOOD.slice(0, -1),
    "comments and empty lines": `# first\n\nhfc0 policy\n# id\nid ${ID}\n\nversion 3\n#\n${LINE}\n\n`,
    "largest version": GOOD.replace("version 3", "version 9007199254740991"),
    "256 purposes": purposes(256),
    "exactly 65536 UTF-8 bytes": GOOD + "#".repeat(65534 - GOOD.length) + "é",
    "name of 63 characters": GOOD.replace("archive", "a".repeat(63)),
  };
  for (const [name, text] of Object.entries(accepted)) {
    assert.ok(parsePolicy(text), name);
    assert.ok(parsePolicy(Buffer.from(text)), name);
  }
});

test("a name such as constructor is only a name", () => {
  assert.equal(parsePolicy(GOOD).rule("constructor"), undefined);
  assert.equal(parsePolicy(GOOD).rule("__proto__"), undefined);
  assert.ok(parsePolicy(GOOD.replace("archive", "constructor")).rule("constructor"));
});

test("every other form is refused", async () => {
  const swap = (from: string, to: string) => {
    assert.ok(GOOD.includes(from), from);
    return GOOD.replace(from, to);
  };
  const broken: Record<string, string | Uint8Array> = {
    empty: "",
    "CR LF": GOOD.replaceAll("\n", "\r\n"),
    "CR in a comment": `#\r\n${GOOD}`,
    "byte order mark": `\ufeff${GOOD}`,
    "byte order mark in bytes": Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(GOOD)]),
    "not UTF-8": Buffer.concat([Buffer.from(`${GOOD}#`), Buffer.from([0xff])]),
    "half a character": `${GOOD}#\ud800`,
    "one byte over in UTF-8": GOOD + "#".repeat(65535 - GOOD.length) + "é",
    "other first line": swap("hfc0", "hfc1"),
    "lines in another order": `hfc0 policy\nversion 3\nid ${ID}\n${LINE}\n`,
    "capital hex": swap(ID, ID.toUpperCase()),
    "short ID": swap(ID, ID.slice(2)),
    "version 0": swap("version 3", "version 0"),
    "leading zero": swap("version 3", "version 03"),
    sign: swap("version 3", "version +3"),
    "version 2^53": swap("version 3", "version 9007199254740992"),
    "version of 20 digits": swap("version 3", "version 10000000000000000000"),
    "digits of another script": swap("version 3", "version \u0663"),
    "no purpose": START,
    "257 purposes": purposes(257),
    "purpose twice": `${GOOD}${LINE}\n`,
    "two spaces": swap("purpose ", "purpose  "),
    "space at the end": swap(LINE, `${LINE} `),
    "space at the start": swap(LINE, ` ${LINE}`),
    tab: swap("purpose ", "purpose\t"),
    "field missing": swap(" signed=yes", ""),
    "fields in another order": swap("signed=yes min-version=1", "min-version=1 signed=yes"),
    "unknown field": swap(LINE, `${LINE} more=1`),
    "capital in the name": swap("archive", "Archive"),
    "name of 64 characters": swap("archive", "a".repeat(64)),
    "name that starts with a hyphen": swap("archive", "-a"),
    "write not in read": swap("write=hybrid-x25519", "write=pure-1024"),
    "write of two suites": swap("write=hybrid-x25519", "write=hybrid-x25519,hybrid-p384"),
    "read in another order": swap("hybrid-x25519,hybrid-p384", "hybrid-p384,hybrid-x25519"),
    "read twice": swap("hybrid-x25519,hybrid-p384", "hybrid-x25519,hybrid-x25519"),
    "empty read": swap("read=hybrid-x25519,hybrid-p384", "read="),
    "comma at the end": swap("hybrid-p384 ", "hybrid-p384, "),
    "unknown suite": swap("hybrid-p384", "constructor"),
    "signed=true": swap("signed=yes", "signed=true"),
    "min-version 0": swap("min-version=1", "min-version=0"),
    "min-version over version": swap("min-version=1", "min-version=4"),
  };
  for (const [name, text] of Object.entries(broken)) await refused("bad-policy", () => parsePolicy(text), name);
  await refused("bad-argument", () => parsePolicy(undefined as unknown as string));
});

test("a new policy has a fresh ID and only the purposes asked for", async () => {
  const purpose = { name: "a", suite: "pure-1024", signed: true } as const;
  const policy = newPolicy([purpose]);
  assert.notEqual(policy.id, newPolicy([purpose]).id);
  assert.equal(policy.version, 1);
  assert.equal(parsePolicy(policy.toString()).toString(), policy.toString());
  const line = "purpose b write=pure-1024 read=pure-1024 signed=no min-version=1";
  await refused("bad-argument", () => newPolicy([{ ...purpose, name: `x\n${line}\npurpose y` }]));
  await refused("bad-argument", () => newPolicy([{ ...purpose, suite: "aes" as SuiteName }]));
  await refused("bad-policy", () => newPolicy([]));
  await refused("bad-policy", () => newPolicy([purpose, purpose]));
});

test("the policy builder refuses missing or mistyped JavaScript fields before writing text", async () => {
  const valid = { name: "a", suite: "pure-1024", signed: false };
  const changes = [{ signed: "no" }, { signed: undefined }, { name: undefined }, { name: 1 }];
  for (const value of [null, {}, [null], Array(1), ...changes.map((change) => [{ ...valid, ...change }])]) {
    await refused("bad-argument", () => newPolicy(value as NewPurpose[]));
  }
});
