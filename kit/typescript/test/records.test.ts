// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import { open, pattern, refused, same, seal, setup } from "./helpers.ts";

const RECORD = 65564;

test("records cannot be moved, dropped, repeated or taken from another file", async () => {
  const one = await setup("pure-1024", false);
  const plaintext = pattern(3 * 65536);
  const file = await seal(one, plaintext);
  const other = await seal(one, plaintext);
  const start = file.length - 3 * RECORD;
  const head = file.subarray(0, start);
  const [a, b, c] = [0, 1, 2].map((index) => file.subarray(start + index * RECORD, start + (index + 1) * RECORD));
  const foreign = other.subarray(start + RECORD, start + 2 * RECORD);
  assert.ok(a && b && c);
  assert.ok(same((await open(one, Buffer.concat([head, a, b, c]))).plaintext, plaintext));
  const mixtures = {
    swapped: [b, a, c],
    "last dropped": [a, b],
    "middle dropped": [a, c],
    repeated: [a, b, b, c],
    "last repeated": [a, b, c, c],
    foreign: [a, foreign, c],
  };
  for (const [name, records] of Object.entries(mixtures)) {
    await refused("failed", open(one, Buffer.concat([head, ...records])), name);
  }
  await refused("failed", open(one, Buffer.concat([other.subarray(0, start), a, b, c])), "another header");
});

// Measure the work done by this process, including its WebCrypto workers.
// A busy runner can pause it for most of a wall-clock sample.
function cpuMilliseconds(): number {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000;
}

test("CPU time grows in proportion to the size", async () => {
  const one = await setup("hybrid-x25519", true);
  const measure = async (megabytes: number) => {
    const plaintext = pattern(megabytes * 2 ** 20);
    const start = cpuMilliseconds();
    const file = await seal(one, plaintext);
    const middle = cpuMilliseconds();
    const opened = await open(one, file);
    const end = cpuMilliseconds();
    assert.ok(same(opened.plaintext, plaintext));
    return { seal: middle - start, open: end - middle };
  };
  const middleOfThree = async (megabytes: number) => {
    const runs = [await measure(megabytes), await measure(megabytes), await measure(megabytes)];
    const middle = (step: "seal" | "open") => runs.map((r) => r[step]).sort((a, b) => a - b)[1]!;
    return { seal: middle("seal"), open: middle("open") };
  };
  const small = await middleOfThree(8);
  const large = await middleOfThree(64);
  // Eight times the size. Quadratic work would take 64 times as long.
  for (const step of ["seal", "open"] as const) {
    const report = `${step} CPU: 8 MiB in ${small[step].toFixed(0)} ms, 64 MiB in ${large[step].toFixed(0)} ms`;
    console.log(report);
    assert.ok(large[step] < 24 * Math.max(small[step], 5), report);
  }
});
