// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";
import { HybridFileError } from "../src/api.ts";
import type { SuiteName } from "../src/api.ts";
import { open, pattern, same, seal, setup } from "./helpers.ts";

/**
 * Changes each byte of a small file, cuts the file at each length, and expects a
 * refusal every time. The suites are in files of their own so that Node can run
 * them side by side.
 */
export function testTampering(suite: SuiteName): void {
  for (const signed of [false, true]) {
    const kind = `${suite}, ${signed ? "signed" : "unsigned"}`;

    test(`every changed byte is refused, ${kind}`, async () => {
      const one = await setup(suite, signed);
      const file = await seal(one, pattern(20));
      await inBatches(file.length, async (at) => {
        const changed = file.slice();
        changed[at] = (changed[at] ?? 0) ^ (1 << (at % 8));
        await expectRefusal(open(one, changed), `byte ${at}`);
      });
      assert.ok(same((await open(one, file)).plaintext, pattern(20)));
    });

    test(`every shorter or longer file is refused, ${kind}`, async () => {
      const one = await setup(suite, signed);
      const file = await seal(one, pattern(20));
      await inBatches(file.length, (length) => expectRefusal(open(one, file.subarray(0, length)), `${length} bytes`));
      await expectRefusal(open(one, Buffer.concat([file, Buffer.alloc(1)])), "one byte more");
      await expectRefusal(open(one, Buffer.concat([file, file])), "the file twice");
    });
  }
}

async function inBatches(count: number, work: (index: number) => Promise<void>): Promise<void> {
  for (let start = 0; start < count; start += 64) {
    await Promise.all(Array.from({ length: Math.min(64, count - start) }, (_, index) => work(start + index)));
  }
}

async function expectRefusal(work: Promise<unknown>, what: string): Promise<void> {
  const error = await work.then(
    () => undefined,
    (reason: unknown) => reason,
  );
  assert.ok(error instanceof HybridFileError, `${what}: ${error === undefined ? "accepted" : String(error)}`);
}
