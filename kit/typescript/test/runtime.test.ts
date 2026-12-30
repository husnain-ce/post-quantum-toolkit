// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { UnsupportedRuntimeError } from "../src/api.ts";
import { checkRuntime } from "../src/suites/webcrypto.ts";
import type { PostQuantumSubtle } from "../src/suites/webcrypto.ts";

const real = globalThis.crypto.subtle as unknown as PostQuantumSubtle;

/** The runtime's own WebCrypto with some calls replaced. */
function changed(replacement: Partial<PostQuantumSubtle>): PostQuantumSubtle {
  return {
    importKey: (...args) => real.importKey(...args),
    exportKey: (...args) => real.exportKey(...args),
    getPublicKey: (...args) => real.getPublicKey(...args),
    encapsulateBits: (...args) => real.encapsulateBits(...args),
    decapsulateBits: (...args) => real.decapsulateBits(...args),
    sign: (...args) => real.sign(...args),
    verify: (...args) => real.verify(...args),
    ...replacement,
  };
}

test("this runtime passes", async () => {
  assert.ok(await checkRuntime(changed({})));
});

test("a runtime that lacks something is refused", async () => {
  const lacking = {
    "no WebCrypto": undefined as unknown as PostQuantumSubtle,
    "unknown key format": changed({ importKey: () => Promise.reject(new TypeError("raw-seed")) }),
    "cannot export public bytes": changed({ exportKey: async () => { throw new TypeError("raw-public"); } }),
    "cannot import public bytes": changed({
      importKey: async (...args) => {
        if (args[0] === "raw-public") throw new TypeError("raw-public");
        return real.importKey(...args);
      },
    }),
    "contexts refused": changed({ sign: () => Promise.reject(new DOMException("context", "NotSupportedError")) }),
  };
  for (const [name, subtle] of Object.entries(lacking)) {
    await assert.rejects(checkRuntime(subtle), UnsupportedRuntimeError, name);
    await assert.rejects(checkRuntime(subtle), /Use Node\.js 24\.8 or later, or Bun/, name);
  }
});

test("a runtime that gives wrong results is refused", async () => {
  const context = new Uint8Array(0);
  const wrong = {
    "ignores contexts": changed({
      sign: (how, key, data) => real.sign({ ...how, context }, key, data),
      verify: (how, key, signature, data) => real.verify({ ...how, context }, key, signature, data),
    }),
    "accepts every signature": changed({ verify: async () => true }),
    "accepts no signature": changed({ verify: async () => false }),
    "decapsulates to something else": changed({ decapsulateBits: async () => new ArrayBuffer(32) }),
  };
  for (const [name, subtle] of Object.entries(wrong)) {
    await assert.rejects(checkRuntime(subtle), /wrong result in the self-test/, name);
  }
});

test("after a failed self-test every call is refused", () => {
  // In a process of its own, because the result is kept for the life of a process.
  const script = fileURLToPath(new URL("broken-runtime.ts", import.meta.url));
  const result = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(result.stdout, "refused 6 of 6\n", result.stderr);
});
