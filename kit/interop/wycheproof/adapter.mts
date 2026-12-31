// SPDX-License-Identifier: Apache-2.0 OR MIT
// Answers the questions of check.py with the modules of the TypeScript library.
import { createInterface } from "node:readline";
import { ecdsaP384, ed25519, p384, x25519 } from "../../typescript/src/suites/curves.ts";
import { keySchedule } from "../../typescript/src/suites/hpke.ts";
import { mlKem } from "../../typescript/src/suites/kem.ts";
import { aeadOpen, hkdfExpand, hkdfExtract } from "../../typescript/src/suites/primitives.ts";
import type { HashName } from "../../typescript/src/suites/primitives.ts";
import { PURE_1024 } from "../../typescript/src/suites/parts.ts";
import { mlDsa } from "../../typescript/src/suites/signature.ts";

type Bytes = Uint8Array<ArrayBuffer>;
const NONE = new Uint8Array(0);
const KEM = { "768": mlKem("ML-KEM-768", 1184, 1088), "1024": mlKem("ML-KEM-1024", 1568, 1568) };
const DSA = { "65": mlDsa("ML-DSA-65"), "87": mlDsa("ML-DSA-87") };

function need(holds: boolean): Bytes {
  if (!holds) throw new Error("refused");
  return NONE;
}

async function answer(q: Record<string, string | number>): Promise<Uint8Array> {
  const b = (name: string): Bytes => new Uint8Array(Buffer.from(String(q[name]), "hex"));
  const kem = () => KEM[q["set"] as keyof typeof KEM];
  const dsa = () => DSA[q["set"] as keyof typeof DSA];
  switch (q["op"]) {
    case "mlkem-public":
      return kem().publicOf(b("seed"));
    case "mlkem-check":
      return need(await kem().isPublic(b("public")));
    case "mlkem-open":
      return kem().decapsulate(b("seed"), b("ciphertext"));
    case "hpke-open": {
      const secret = await PURE_1024.kem.decapsulate(b("seed"), b("enc"));
      const { key, nonce } = keySchedule(PURE_1024.hpke, secret, b("info"));
      return aeadOpen(key, nonce, b("associated"), b("ciphertext"));
    }
    case "mldsa-public":
      return dsa().publicOf(b("seed"));
    case "mldsa-verify":
      return need(await dsa().verify(b("public"), b("context"), b("message"), b("signature")));
    case "ed25519-verify":
      return need(ed25519.verify(b("public"), b("message"), b("signature")));
    case "p384-verify":
      return need(ecdsaP384.verify(b("public"), b("message"), b("signature")));
    case "p384-agree":
      return p384.agree(b("key"), b("public"));
    case "x25519-agree":
      return x25519.agree(b("key"), b("public"));
    case "hkdf": {
      const hash: HashName = q["set"] === "256" ? "sha256" : "sha384";
      return hkdfExpand(hash, hkdfExtract(hash, b("salt"), b("key")), b("info"), Number(q["size"]));
    }
    case "gcm-open":
      return aeadOpen(b("key"), b("nonce"), b("associated"), b("ciphertext"));
  }
  console.error("unknown question", q["op"]);
  process.exit(2);
}

for await (const line of createInterface({ input: process.stdin })) {
  const q = JSON.parse(line) as Record<string, string | number>;
  try {
    console.log("ok", Buffer.from(await answer(q)).toString("hex"));
  } catch {
    console.log("refused");
  }
}
