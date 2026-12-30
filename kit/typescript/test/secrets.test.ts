// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";
import * as hfc from "../src/api.ts";
import { open, refused, seal, setup } from "./helpers.ts";

/** The ways in which the bytes of a secret could be written. */
function formsOf(secretText: string): string[] {
  const seed = Buffer.from(secretText.split(".")[3] ?? "", "base64url").subarray(0, -4);
  const start = seed.subarray(0, 6);
  return [
    secretText.split(".")[3]?.slice(0, 12) ?? "",
    seed.toString("base64").slice(0, 8),
    start.toString("hex"),
    [...start].join(","),
    [...start].join(", "),
    [...start].map((byte) => byte.toString(16).padStart(2, "0")).join(" "),
  ];
}

function assertHidden(output: string, secretText: string, how: string): void {
  for (const form of formsOf(secretText)) assert.ok(!output.includes(form), `${how} shows the secret`);
}

test("printing a secret key does not show it", async () => {
  for (const suite of hfc.SUITE_NAMES) {
    for (const make of [hfc.generateDecryptionKey, hfc.generateSigningKey]) {
      const key = await make(suite);
      const other = await make(suite);
      const compare = () => {
        try {
          assert.deepStrictEqual(key, other);
        } catch (error) {
          return String(error);
        }
        return assert.fail("two keys are equal");
      };
      const outputs = {
        inspect: inspect(key),
        "inspect of everything": inspect(key, { showHidden: true, depth: Infinity, getters: true }),
        "inspect without our method": inspect(key, { showHidden: true, depth: Infinity, customInspect: false }),
        "inspect in an object": inspect({ list: [key] }),
        JSON: JSON.stringify({ key }),
        template: `${key}`,
        sum: "" + key,
        properties: inspect(Object.getOwnPropertyDescriptors(key), { depth: Infinity }),
        "failed comparison": compare(),
      };
      for (const [how, output] of Object.entries(outputs)) assertHidden(output, key.exportSecretText(), how);
      assert.ok(outputs.inspect.includes(key.id));
      assert.match(outputs.template, /secret hidden/);
    }
  }
});

test("console.log does not show a secret key", () => {
  const api = new URL("../src/api.ts", import.meta.url).href;
  const script = `
    import { generateDecryptionKey } from ${JSON.stringify(api)};
    const key = await generateDecryptionKey("hybrid-x25519");
    process.stderr.write("SECRET " + key.exportSecretText() + "\\n");
    console.log(key, [key], { key }, "%o", key);
    console.dir(key, { showHidden: true, depth: null });
    console.table([key]);
  `;
  const { stdout, stderr } = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8",
    cwd: fileURLToPath(new URL(".", import.meta.url)),
  });
  const secret = /SECRET (.+)/.exec(stderr)?.[1];
  assert.ok(secret, stderr);
  assert.match(stdout, /secret hidden/);
  assertHidden(stdout, secret, "console.log");
});

test("errors do not show a secret key", async () => {
  const text = (await hfc.generateSigningKey("hybrid-p384")).exportSecretText();
  const attempts = [
    hfc.parseSigningKey(`${text}x`),
    hfc.parseSigningKey(`${text} `),
    hfc.parseVerificationKey(text),
    hfc.parseSigningKey(`${text}\n${text}`),
  ];
  for (const attempt of attempts) {
    const error = await attempt.then(
      () => assert.fail("accepted"),
      (reason: unknown) => reason,
    );
    assertHidden(inspect(error, { showHidden: true, depth: Infinity }), text, "an error");
  }
});

test("a failed file does not say which step failed", async () => {
  const key = await hfc.generateDecryptionKey("hybrid-x25519");
  const policy = hfc.newPolicy([{ name: "a", suite: "hybrid-x25519", signed: false }]);
  const file = await hfc.seal(new Uint8Array(9), { policy, purpose: "a", recipients: [key.publicKey] });
  // Offsets from the end: a record of 37 bytes, the tag of 32, the wrapped key of 48.
  const messages = new Set<string>();
  for (const fromEnd of [1, 37, 50, 80, 200]) {
    const changed = file.slice();
    const at = changed.length - fromEnd;
    changed[at] = (changed[at] ?? 0) ^ 1;
    messages.add(await refused("failed", hfc.open(changed, { policy, purpose: "a", key })));
  }
  assert.equal(messages.size, 1);
});

test("a cloned secret key cannot open a file and the original ID is immutable", async () => {
  const one = await setup("hybrid-x25519", false);
  const file = await seal(one, new Uint8Array());
  await refused("bad-argument", open({ ...one, key: structuredClone(one.key) }, file));
  assert.throws(() => Object.assign(one.key, { id: "other" }), TypeError);
});

test("printing an opened file omits the content", async () => {
  const one = await setup("pure-1024", false);
  const plain = new TextEncoder().encode("private content for printing test");
  const result = await open(one, await seal(one, plain));
  assert.deepEqual(result.plaintext, plain);
  assert.deepEqual({ ...result }, { header: result.header });
  assert.deepEqual(JSON.parse(JSON.stringify(result)), JSON.parse(JSON.stringify({ header: result.header })));
  for (const text of [inspect(result), inspect([result]), inspect(result, { customInspect: false })]) {
    assert.ok(!text.includes("Uint8Array") && !text.includes("112, 114"));
  }
});

test("console.table does not read the plaintext of an opened file", () => {
  const helpers = new URL("./helpers.ts", import.meta.url).href;
  const script = `
    import { open, seal, setup } from ${JSON.stringify(helpers)};
    const one = await setup("pure-1024", false);
    const result = await open(one, await seal(one, Uint8Array.of(82, 83, 84, 85)));
    console.table([result]);
  `;
  const { status, stdout } = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8",
  });
  assert.equal(status, 0);
  assert.match(stdout, /header/);
  assert.doesNotMatch(stdout, /plaintext|Uint8Array|82,\s*83/);
});
