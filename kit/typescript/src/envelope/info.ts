// SPDX-License-Identifier: Apache-2.0 OR MIT
import { MAX_PLAINTEXT, parseFile } from "../format/index.ts";
import type { Header, ParsedFile } from "../format/index.ts";
import { toHex } from "../shared/bytes.ts";
import { HybridFileError } from "../shared/errors.ts";
import { suiteByNumber } from "../suites/index.ts";
import type { Suite, SuiteName } from "../suites/index.ts";
import { requireBytes, tooLarge } from "./arguments.ts";

/** What a header says. IDs are 64 hex digits, as on the keys. */
export interface HeaderInfo {
  readonly suite: SuiteName;
  readonly policyId: string;
  readonly policyVersion: number;
  /** When the file says it was made, in UTC seconds since 1970. */
  readonly time: number;
  readonly purpose: string;
  /** Undefined if the file is not signed. */
  readonly signerId: string | undefined;
  readonly recipientIds: readonly string[];
}

/** A header that nobody has checked. Whoever made the file could write anything here. */
export interface UnverifiedHeader extends HeaderInfo {
  readonly verified: false;
}

/** A header whose tag was checked, and also its signature if there is one. */
export interface VerifiedHeader extends HeaderInfo {
  readonly verified: true;
}

/**
 * Reads the header of a file without any key. Use it to find out which key or
 * policy a file needs, and never to decide whether to trust it.
 */
export function inspect(file: Uint8Array): UnverifiedHeader {
  requireBytes(file, "file");
  const { header, suite } = readStructure(file, MAX_PLAINTEXT);
  return { verified: false, ...describe(header, suite) };
}

export function readStructure(file: Uint8Array, limit: number): ParsedFile & { suite: Suite } {
  const parsed = parseFile(file, (number) => suiteByNumber(number)?.sizes);
  if (parsed.plaintextLength > limit) throw tooLarge(limit);
  const suite = suiteByNumber(parsed.header.suite);
  if (suite === undefined) throw new HybridFileError("bad-file", "This is not a valid file: its suite is unknown.");
  return { ...parsed, suite };
}

export function describe(header: Header, suite: Suite): HeaderInfo {
  return {
    suite: suite.name,
    policyId: toHex(header.policyId),
    policyVersion: header.policyVersion,
    time: header.time,
    purpose: header.purpose,
    signerId: header.signerId && toHex(header.signerId),
    recipientIds: header.entries.map((entry) => toHex(entry.recipientId)),
  };
}
