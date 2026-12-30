// SPDX-License-Identifier: Apache-2.0 OR MIT
import { compareBytes, isBytes, strictUtf8, utf8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import { HybridFileError } from "../shared/errors.ts";
import { sha256, suiteByName } from "../suites/index.ts";
import type { Suite } from "../suites/index.ts";

type KeyKind = "public-encryption" | "secret-decryption" | "public-verification" | "secret-signing";

const CHECK_LENGTH = 4;

/** Messages must never quote the text: it may be a secret key. */
export function badKey(problem: string): HybridFileError {
  return new HybridFileError("bad-key", `The key is not valid: ${problem}.`);
}

function checkOf(prefix: string, key: Uint8Array): Uint8Array {
  return sha256(utf8(prefix), key).subarray(0, CHECK_LENGTH);
}

export function encodeKey(kind: KeyKind, suite: Suite, key: Uint8Array): string {
  const prefix = `hfc0.${kind}.${suite.name}.`;
  return prefix + Buffer.concat([key, checkOf(prefix, key)]).toString("base64url");
}

/** Reads a key file: one key, and perhaps comments and empty lines around it. */
export function decodeKey(file: string | Uint8Array, wanted: KeyKind): { suite: Suite; key: Bytes } {
  if (typeof file !== "string" && !isBytes(file)) {
    throw new HybridFileError("bad-argument", "A key must be given as a string or a Uint8Array.");
  }
  const parts = keyLine(file).split(".");
  const [magic, kind, suiteName = "", data = ""] = parts;
  if (parts.length !== 4 || magic !== "hfc0") throw badKey("it does not have the form of a key");
  if (kind !== wanted) throw badKey(`a ${wanted} key is needed here`);
  const suite = suiteByName(suiteName);
  if (suite === undefined) throw badKey("its suite is unknown");

  // Buffer silently skips invalid characters. Round trip to check padding and unused bits too.
  const bytes = Buffer.from(data, "base64url");
  if (bytes.toString("base64url") !== data) throw badKey("its data is not base64url");
  if (bytes.length < CHECK_LENGTH) throw badKey("it is too short");
  const key = new Uint8Array(bytes.subarray(0, -CHECK_LENGTH));
  if (compareBytes(checkOf(`hfc0.${kind}.${suiteName}.`, key), bytes.subarray(-CHECK_LENGTH)) !== 0) {
    throw badKey("its check does not match, so it was mistyped or cut");
  }
  return { suite, key };
}

function keyLine(file: string | Uint8Array): string {
  const text = typeof file === "string" ? file : strictUtf8(file);
  if (text === undefined || !text.isWellFormed()) throw badKey("it is not UTF-8 text");
  const lines = text.split(/\r?\n/);
  if (lines.some((line) => line.includes("\r"))) throw badKey("a CR may stand only directly before an LF");
  const [key, ...more] = lines.filter((line) => line !== "" && !line.startsWith("#"));
  if (key === undefined || more.length > 0) throw badKey("there must be exactly one key");
  return key;
}
