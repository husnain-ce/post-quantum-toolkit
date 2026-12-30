// SPDX-License-Identifier: Apache-2.0 OR MIT

// Run by runtime.test.ts. It breaks the check of signatures in its own process and
// counts the calls that are refused.
import * as hfc from "../src/api.ts";
import { encodeKey } from "../src/keys/text.ts";
import { suiteByName } from "../src/suites/index.ts";
import type { Suite } from "../src/suites/index.ts";
import { HYBRID_X25519 } from "../src/suites/parts.ts";

const subtle = Object.getPrototypeOf(globalThis.crypto.subtle);
Object.defineProperty(subtle, "verify", { value: async () => true });

const suite = suiteByName("hybrid-x25519") as Suite;
const { signature, kem } = HYBRID_X25519;
const bytes = new Uint8Array(64);
const calls = [
  () => hfc.generateSigningKey("hybrid-x25519"),
  () => hfc.generateDecryptionKey("pure-1024"),
  () => hfc.parseEncryptionKey(encodeKey("public-encryption", suite, new Uint8Array(1216))),
  () => signature.sign(bytes, bytes, bytes),
  () => signature.verify(new Uint8Array(1984), bytes, bytes, new Uint8Array(3373)),
  () => kem.encapsulate(new Uint8Array(1216)),
];
let refused = 0;
for (const call of calls) {
  await call().catch((error: unknown) => {
    if (error instanceof hfc.UnsupportedRuntimeError) refused++;
  });
}
console.log(`refused ${refused} of ${calls.length}`);
