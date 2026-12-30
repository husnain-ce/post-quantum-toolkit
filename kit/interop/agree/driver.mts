// SPDX-License-Identifier: Apache-2.0 OR MIT
// Await one call at a time so replies stay in order and only one file is live.
import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import * as hfc from "../../typescript/src/api.ts";

interface Request {
  op: "policy" | "key" | "seal" | "open";
  text: string;
  public: string;
  file: string;
  policy: string;
  purpose: string;
  now: number;
  limit: number;
  recipients: string[];
  sign: string;
  key: string;
  signers: string[];
}

const parsers = {
  "public-encryption": hfc.parseEncryptionKey,
  "public-verification": hfc.parseVerificationKey,
  "secret-decryption": hfc.parseDecryptionKey,
  "secret-signing": hfc.parseSigningKey,
};

async function checkKey(r: Request): Promise<string> {
  for (const [kind, parse] of Object.entries(parsers)) {
    try {
      const key = await parse(r.text);
      if ("publicKey" in key && String(key.publicKey) !== r.public) return "ok different-public";
      return `ok ${kind} ${key.suite} ${key.id}`;
    } catch (e) {
      if (!(e instanceof hfc.HybridFileError && e.kind === "bad-key")) throw e;
    }
  }
  return "bad-key";
}

async function run(r: Request): Promise<string> {
  if (r.op === "key") return checkKey(r);
  if (r.op === "policy") {
    hfc.parsePolicy(r.text);
    return "ok";
  }
  const data = Buffer.from(r.file, "base64");
  const options = { policy: hfc.parsePolicy(r.policy), purpose: r.purpose, now: r.now };
  if (r.op === "seal") {
    const file = await hfc.seal(data, {
      ...options,
      recipients: await Promise.all(r.recipients.map(k => hfc.parseEncryptionKey(k))),
      signingKey: r.sign ? await hfc.parseSigningKey(r.sign) : undefined,
    });
    return "sealed " + Buffer.from(file).toString("base64");
  }
  if (r.op !== "open") throw new Error("unknown request");
  const { plaintext } = await hfc.open(data, {
    ...options,
    maxPlaintext: r.limit,
    key: await hfc.parseDecryptionKey(r.key),
    trustedSigners: await Promise.all(r.signers.map(k => hfc.parseVerificationKey(k))),
  });
  return `ok ${plaintext.length} ${createHash("sha256").update(plaintext).digest("hex")}`;
}

for await (const line of createInterface({ input: process.stdin })) {
  try {
    console.log(await run(JSON.parse(line)));
  } catch (e) {
    if (!(e instanceof hfc.HybridFileError)) throw e;
    console.log(e.kind);
  }
}
