// SPDX-License-Identifier: Apache-2.0 OR MIT
import * as hfc from "../api.ts";
import type { SuiteName } from "../api.ts";
import { Arguments, UsageError } from "./arguments.ts";
import { CommandError, read, readSecret, SIZE_ADVICE, writeNew } from "./files.ts";

export const VERSION = "0.1.0";

export const USAGE = `Usage:
  hfc keygen encryption|signing --suite NAME --out FILE
  hfc policy --purpose NAME --suite NAME [--signed] --out FILE
  hfc seal --policy FILE --purpose NAME --to PUB [--to PUB ...] [--sign KEY] --in FILE --out FILE
  hfc open --policy FILE --purpose NAME --key KEY [--trust PUB ...] --in FILE --out FILE
  hfc id FILE
  hfc inspect FILE
  hfc --version

Suites: ${hfc.SUITE_NAMES.join(", ")}
KEY and PUB are key files. keygen writes the secret key to FILE and the public key to FILE.pub.
No command replaces an existing file.
`;

/** Each command returns what it wants to print. */
export const COMMANDS: ReadonlyMap<string, (argv: readonly string[]) => Promise<string>> = new Map([
  ["keygen", keygen],
  ["policy", policy],
  ["seal", seal],
  ["open", open],
  ["id", id],
  ["inspect", inspect],
]);

async function keygen(argv: readonly string[]): Promise<string> {
  const args = new Arguments(argv, { one: ["suite", "out"], words: ["encryption|signing"] });
  const suite = suiteName(args.get("suite"));
  const key = await generate(args.words[0], suite);
  const out = args.get("out");
  await writeNew([
    { path: out, data: `${key.exportSecretText()}\n`, private: true },
    { path: `${out}.pub`, data: `${key.publicKey}\n`, private: false },
  ]);
  return `Wrote the secret key to ${out} and the public key to ${out}.pub\nID ${key.id}\n`;
}

function generate(use: string | undefined, suite: SuiteName): Promise<hfc.DecryptionKey | hfc.SigningKey> {
  if (use === "encryption") return hfc.generateDecryptionKey(suite);
  if (use === "signing") return hfc.generateSigningKey(suite);
  throw new UsageError("Say which key to make: encryption or signing.");
}

async function id(argv: readonly string[]): Promise<string> {
  const path = new Arguments(argv, { words: ["FILE"] }).words[0] ?? "";
  let bytes = await read(path);
  // This line names the kind. Comments may stand before it.
  const lines = Buffer.from(bytes).toString("latin1").split("\n");
  const kind = lines.find((line) => line.startsWith("hfc0.")) ?? "";
  if (kind.startsWith("hfc0.secret-")) bytes = await readSecret(path, "FILE");
  if (kind.startsWith("hfc0.secret-decryption.")) return `${(await hfc.parseDecryptionKey(bytes)).id}\n`;
  if (kind.startsWith("hfc0.secret-signing.")) return `${(await hfc.parseSigningKey(bytes)).id}\n`;
  if (kind.startsWith("hfc0.public-verification.")) return `${(await hfc.parseVerificationKey(bytes)).id}\n`;
  return `${(await hfc.parseEncryptionKey(bytes)).id}\n`;
}

async function policy(argv: readonly string[]): Promise<string> {
  const args = new Arguments(argv, { one: ["purpose", "suite", "out"], flags: ["signed"] });
  const made = hfc.newPolicy([
    { name: args.get("purpose"), suite: suiteName(args.get("suite")), signed: args.has("signed") },
  ]);
  await writeNew([{ path: args.get("out"), data: made.toString(), private: false }]);
  return `Wrote the policy to ${args.get("out")}\nID ${made.id}\n`;
}

async function seal(argv: readonly string[]): Promise<string> {
  const args = new Arguments(argv, { one: ["policy", "purpose", "in", "out"], optional: ["sign"], many: ["to"] });
  if (args.all("to").length === 0) throw new UsageError("--to is missing.");
  const signer = args.find("sign");
  const file = await hfc.seal(await read(args.get("in"), hfc.fileLimit()), {
    policy: hfc.parsePolicy(await read(args.get("policy"))),
    purpose: args.get("purpose"),
    recipients: await each(args.all("to"), hfc.parseEncryptionKey),
    signingKey: signer === undefined ? undefined : await hfc.parseSigningKey(await readSecret(signer, "--sign")),
  });
  await writeNew([{ path: args.get("out"), data: file, private: false }]);
  return `Wrote ${args.get("out")}\n`;
}

async function open(argv: readonly string[]): Promise<string> {
  const args = new Arguments(argv, { one: ["policy", "purpose", "key", "in", "out"], many: ["trust"] });
  const { plaintext, header } = await hfc.open(await read(args.get("in"), hfc.fileLimit()), {
    policy: hfc.parsePolicy(await read(args.get("policy"))),
    purpose: args.get("purpose"),
    key: await hfc.parseDecryptionKey(await readSecret(args.get("key"), "--key")),
    trustedSigners: await each(args.all("trust"), hfc.parseVerificationKey),
  });
  // It was worth encrypting, so other users of this computer do not get to read it.
  await writeNew([{ path: args.get("out"), data: plaintext, private: true }]);
  const signer = header.signerId === undefined ? "Not signed: anyone with the public key can have made it." : `Signed by ${header.signerId}`;
  return `Wrote ${args.get("out")}\n${signer}\n`;
}

async function inspect(argv: readonly string[]): Promise<string> {
  const args = new Arguments(argv, { words: ["FILE"] });
  const header = hfc.inspect(await read(args.words[0] ?? "", hfc.fileLimit()));
  return [
    "Not verified. Anyone could have written these fields.",
    `suite           ${header.suite}`,
    `purpose         ${header.purpose}`,
    `policy          ${header.policyId}`,
    `policy version  ${header.policyVersion}`,
    `time            ${header.time}`,
    `signer          ${header.signerId ?? "none"}`,
    ...header.recipientIds.map((id) => `recipient       ${id}`),
    "",
  ].join("\n");
}

async function each<T>(paths: readonly string[], parse: (text: Uint8Array) => Promise<T>): Promise<T[]> {
  // Each input has its own limit. Keep just one file open at a time.
  const keys: T[] = [];
  for (const path of paths) keys.push(await parse(await read(path)));
  return keys;
}

function suiteName(name: string): SuiteName {
  const suite = hfc.SUITE_NAMES.find((known) => known === name);
  if (suite === undefined) throw new UsageError(`--suite must be one of ${hfc.SUITE_NAMES.join(", ")}.`);
  return suite;
}

export function explain(error: unknown): string {
  if (error instanceof hfc.HybridFileError && error.kind === "too-large") return SIZE_ADVICE + " (too-large)";
  if (error instanceof hfc.HybridFileError) return `${error.message} (${error.kind})`;
  if (error instanceof CommandError || error instanceof hfc.UnsupportedRuntimeError) return error.message;
  return "Something went wrong that this program did not expect.";
}
