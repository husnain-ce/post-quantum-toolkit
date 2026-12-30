// SPDX-License-Identifier: Apache-2.0 OR MIT
import { MAX_PLAINTEXT, fileLimit as encodedLimit } from "../format/index.ts";
import { Policy } from "../policy/index.ts";
import type { PurposeRule } from "../policy/index.ts";
import { isBytes } from "../shared/bytes.ts";
import { HybridFileError } from "../shared/errors.ts";
import { isVersionOrTime } from "../shared/limits.ts";

// Many callers write plain JavaScript, so the types alone protect nobody.

export interface FileOptions {
  readonly policy: Policy;
  /** What the file is for. The reader must name the same purpose. */
  readonly purpose: string;
  /** UTC seconds since 1970. The clock is used if this is left out. */
  readonly now?: number | undefined;
  /** The most plaintext to accept, in bytes. 256 MiB if left out. Zero permits only empty plaintext. */
  readonly maxPlaintext?: number | undefined;
}

export function badArgument(message: string): HybridFileError {
  return new HybridFileError("bad-argument", message);
}

export function requireBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (!isBytes(value)) throw badArgument(`Pass the ${name} as a readable Uint8Array.`);
}

/** Check the snapshot. Array.every on the original would skip holes. */
export function requireListOf<T>(
  value: unknown,
  type: Function & { prototype: T },
  name: string,
): T[] {
  const copy: T[] | undefined = Array.isArray(value) ? [...value] : undefined;
  if (!copy || copy.some((item) => !(item instanceof type))) {
    throw badArgument(`The ${name} must be a list of ${type.name} objects.`);
  }
  return copy;
}

// The year 9999 ends here. Above it, a caller has most likely given
// milliseconds, and a file from the future would look old.
const LAST_SECOND = 253_402_300_799;

export function readOptions(options: FileOptions) {
  const limit = readLimit(options);
  const { policy, purpose, now = Math.floor(Date.now() / 1000) } = options;
  if (!(policy instanceof Policy)) throw badArgument("The policy must come from parsePolicy or newPolicy.");
  if (typeof purpose !== "string") throw badArgument("The purpose must be a string.");
  if (!isVersionOrTime(now) || now > LAST_SECOND) throw badArgument("Give the time in whole seconds since 1970, not in milliseconds.");
  return { policy, purpose, now, limit };
}

export function requireRule(policy: Policy, purpose: string): PurposeRule {
  const rule = policy.rule(purpose);
  if (rule === undefined) throw new HybridFileError("not-allowed", "The policy does not have this purpose.");
  return rule;
}

export const DEFAULT_MAX_PLAINTEXT = 256 * 1024 * 1024;

/** Read one byte beyond this size to detect an oversized file.
 * Omit maxPlaintext for 256 MiB. Zero permits only empty plaintext. */
export function fileLimit(maxPlaintext = DEFAULT_MAX_PLAINTEXT): number {
  return encodedLimit(readLimit({ maxPlaintext }));
}

export function readLimit(options: Pick<FileOptions, "maxPlaintext">): number {
  if (!options || typeof options !== "object" || Array.isArray(options)) throw badArgument("Give an options object.");
  const { maxPlaintext: bytes = DEFAULT_MAX_PLAINTEXT } = options;
  if (!Number.isInteger(bytes) || bytes < 0 || bytes > MAX_PLAINTEXT) {
    throw badArgument(`Set maxPlaintext to a whole number of bytes from 0 to ${MAX_PLAINTEXT}.`);
  }
  return bytes;
}

export function tooLarge(limit: number): HybridFileError {
  return new HybridFileError(
    "too-large",
    `The input is over the limit of ${limit} bytes of plaintext. Raise maxPlaintext if you expect files of this size.`,
  );
}
