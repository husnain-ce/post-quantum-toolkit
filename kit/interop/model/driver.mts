// SPDX-License-Identifier: Apache-2.0 OR MIT
// Keep the batch in memory and open one file at a time in input order.
// Space is linear in the batch and time in the total bytes processed.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import * as hfc from "../../typescript/src/api.ts";

interface Call {
  file: number;
  policy: number;
  purpose: string;
  key: string;
  trust: string;
  now: number;
  limit: number;
}

interface Batch {
  files: string[];
  policies: string[];
  decrypt: Record<string, string>;
  verify: Record<string, string>;
  calls: Call[];
}

const batch: Batch = JSON.parse(readFileSync(0, "utf8"));
const files = batch.files.map((data) => Buffer.from(data, "base64"));
const policies = batch.policies.map((text) => hfc.parsePolicy(text));
const keys = new Map<string, hfc.DecryptionKey>();
const trusted = new Map<string, hfc.VerificationKey>();
for (const [name, text] of Object.entries(batch.decrypt)) {
  keys.set(name, await hfc.parseDecryptionKey(text));
}
for (const [name, text] of Object.entries(batch.verify)) {
  trusted.set(name, await hfc.parseVerificationKey(text));
}

function digest(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

async function run(c: Call): Promise<string> {
  const file = files[c.file];
  const policy = policies[c.policy];
  const key = keys.get(c.key);
  const signer = trusted.get(c.trust);
  if (!file || !policy || !key || (c.trust && !signer)) throw new Error("missing fixture");
  try {
    const { plaintext, header: h } = await hfc.open(file, {
      policy, purpose: c.purpose, now: c.now, maxPlaintext: c.limit,
      key, trustedSigners: signer ? [signer] : [],
    });
    if (h.verified !== true) return "unverified";
    return ["ok", plaintext.length, digest(plaintext), h.suite, h.policyId,
      h.policyVersion, h.time, h.purpose, h.signerId ?? "-", h.recipientIds.join(",")].join(" ");
  } catch (e) {
    if (!(e instanceof hfc.HybridFileError)) throw e;
    return e.kind === "failed" ? "failed " + digest(e.message) : e.kind;
  }
}

const answers: string[] = [];
for (const c of batch.calls) answers.push(await run(c));
process.stdout.write(answers.join("\n") + "\n");
