// SPDX-License-Identifier: Apache-2.0 OR MIT
import { randomBytes, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import * as hfc from "../typescript/src/api.ts";

type Request = {
  mode: "time" | "seal" | "open" | "repeat";
  suite: hfc.SuiteName | "aes";
  recipients: number;
  signed: boolean;
  purpose: string;
  sizes: number[];
};
type Times = { reader_ns?: number; signer_ns?: number };
const clock = process.hrtime.bigint;

async function setup(q: Request, count: number, times: Times) {
  const { suite, purpose, signed } = q;
  if (suite === "aes") return;
  const policy = hfc.newPolicy([{ name: purpose, suite, signed }]);
  const keys: hfc.DecryptionKey[] = [];
  // Match the sequential key generation in the other two languages.
  const start = clock();
  for (let i = 0; i < count; i++) keys.push(await hfc.generateDecryptionKey(suite));
  times.reader_ns = Number(clock() - start);
  let signingKey;
  if (signed) {
    const before = clock();
    signingKey = await hfc.generateSigningKey(suite);
    times.signer_ns = Number(clock() - before);
  }
  const recipients = keys.map((key) => key.publicKey);
  const trustedSigners = signingKey ? [signingKey.publicKey] : [];
  return {
    seal: { policy, purpose, recipients, signingKey },
    open: { policy, purpose, key: keys[0]!, trustedSigners },
  };
}

async function sample(size: number, options: Awaited<ReturnType<typeof setup>>, sealOnly: boolean) {
  const data = Buffer.alloc(size, 90);
  let start, sealed, opened, wire, plain;
  if (options === undefined) {
    const key = await webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const algorithm = { name: "AES-GCM", iv: randomBytes(12) };
    start = clock();
    const file = await webcrypto.subtle.encrypt(algorithm, key, data);
    sealed = clock();
    const bytes = await webcrypto.subtle.decrypt(algorithm, key, file);
    opened = clock();
    wire = file.byteLength;
    plain = new Uint8Array(bytes);
  } else {
    start = clock();
    const file = await hfc.seal(data, options.seal);
    sealed = clock();
    if (sealOnly) return { size, wire: file.length };
    plain = (await hfc.open(file, options.open)).plaintext;
    opened = clock();
    wire = file.length;
  }
  if (!data.equals(plain)) throw Error("Wrong content");
  return { size, wire, seal_ns: Number(sealed - start), open_ns: Number(opened - sealed) };
}

async function readFixture(size: number, purpose: string) {
  const key = await hfc.parseDecryptionKey(readFileSync("reader"));
  const policy = hfc.parsePolicy(readFileSync("policy"));
  const file = readFileSync(String(size) + ".hfc");
  const { plaintext } = await hfc.open(file, { policy, purpose, key });
  // Allocating another complete input to compare here would skew peak RSS.
  if (plaintext.length !== size) throw Error("Wrong length");
  for (let i = 0; i < size; i++) if (plaintext[i] !== 90) throw Error("Wrong content");
  return { size, wire: file.length };
}

// A separate experiment on the outlying curve. Keep the file fixed and let
// later calls reuse memory. Fault counts cover all threads in this process.
async function repeat(q: Request) {
  const options = await setup(q, q.recipients, {});
  if (!options) throw Error("Expected a kit suite");
  const size = q.sizes[0]!;
  const data = Buffer.alloc(size, 90);
  const file = await hfc.seal(data, options.seal);
  const calls = [];
  for (let i = 0; i < 6; i++) {
    const before = process.resourceUsage();
    const start = clock();
    const { plaintext } = await hfc.open(file, options.open);
    const wall_ns = Number(clock() - start);
    const after = process.resourceUsage();
    if (!data.equals(plaintext)) throw Error("Wrong content");
    calls.push({
      wall_ns,
      cpu_us: after.userCPUTime + after.systemCPUTime - before.userCPUTime - before.systemCPUTime,
      minor_faults: after.minorPageFault - before.minorPageFault,
    });
  }
  return { samples: [{ size, wire: file.length, calls }] };
}

async function run(q: Request) {
  if (q.mode === "open") return { samples: [await readFixture(q.sizes[0]!, q.purpose)] };
  if (q.mode === "time" || q.mode === "repeat") await sample(1024, await setup(q, 1, {}), false);
  if (q.mode === "repeat") return repeat(q);
  const times: Times = {};
  const options = await setup(q, q.recipients, times);
  const samples = [];
  for (const size of q.sizes) samples.push(await sample(size, options, q.mode === "seal"));
  return { ...times, samples };
}

const result = await run(JSON.parse(readFileSync(0, "utf8")));
console.log(JSON.stringify({
  ...result,
  rss: process.resourceUsage().maxRSS * 1024,
  buffers: process.memoryUsage().arrayBuffers,
}));
