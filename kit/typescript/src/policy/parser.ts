// SPDX-License-Identifier: Apache-2.0 OR MIT
import { strictUtf8 } from "../shared/bytes.ts";
import { HybridFileError } from "../shared/errors.ts";
import { isPurposeName, isVersionOrTime } from "../shared/limits.ts";
import { suiteByName } from "../suites/index.ts";
import type { SuiteName } from "../suites/index.ts";

const MAX_LENGTH = 65536;
const MAX_PURPOSES = 256;

/** What the policy says about one purpose. */
export interface PurposeRule {
  readonly name: string;
  /** The suite of every file written for this purpose. */
  readonly write: SuiteName;
  /** The suites that may be read, in the order of their numbers. */
  readonly read: readonly SuiteName[];
  readonly signed: boolean;
  /** The oldest policy version accepted for this purpose. */
  readonly minVersion: number;
}

export interface PolicyFields {
  readonly id: string;
  readonly version: number;
  readonly rules: ReadonlyMap<string, PurposeRule>;
}

function badPolicy(problem: string): HybridFileError {
  return new HybridFileError("bad-policy", `The policy is not valid: ${problem}.`);
}

export function parsePolicyText(input: string | Uint8Array): PolicyFields {
  const [magic, idLine, versionLine, ...purposeLines] = contentLines(input);
  if (magic !== "hfc0 policy") throw badPolicy('the first line must be "hfc0 policy"');
  const id = /^id ([0-9a-f]{64})$/.exec(idLine ?? "")?.[1];
  if (id === undefined) throw badPolicy('the second line must be "id" and 64 lowercase hex digits');
  const version = readNumber(/^version ([0-9]+)$/.exec(versionLine ?? "")?.[1]);
  if (version === undefined) throw badPolicy('the third line must be "version" and a number from 1');
  if (purposeLines.length < 1 || purposeLines.length > MAX_PURPOSES) {
    throw badPolicy(`it must have 1 to ${MAX_PURPOSES} purpose lines`);
  }

  const rules = new Map<string, PurposeRule>();
  for (const line of purposeLines) {
    const rule = parsePurpose(line, version);
    if (rules.has(rule.name)) throw badPolicy(`the purpose ${rule.name} appears twice`);
    rules.set(rule.name, rule);
  }
  return { id, version, rules };
}

function contentLines(input: string | Uint8Array): string[] {
  if (Buffer.byteLength(input) > MAX_LENGTH) throw badPolicy(`it is longer than ${MAX_LENGTH} bytes`);
  const text = typeof input === "string" ? input : strictUtf8(input);
  if (text === undefined || !text.isWellFormed()) throw badPolicy("it is not UTF-8 text");
  if (text.includes("\r")) throw badPolicy("lines must end with LF, without CR");
  return text.split("\n").filter((line) => line !== "" && !line.startsWith("#"));
}

const PURPOSE_LINE = /^purpose ([^ ]+) write=([^ ]+) read=([^ ]+) signed=(yes|no) min-version=([0-9]+)$/;

function parsePurpose(line: string, version: number): PurposeRule {
  const [, name = "", write = "", read = "", signed, minimum] = PURPOSE_LINE.exec(line) ?? [];
  if (!isPurposeName(name)) throw badPolicy("a purpose line does not have the right form or name");
  const writeSuite = suiteByName(write);
  const readSuites = read.split(",").map(suiteByName);
  if (!writeSuite || !readSuites.every((suite) => suite !== undefined)) {
    throw badPolicy(`the purpose ${name} names an unknown suite`);
  }
  if (readSuites.some((suite, index) => suite.number <= (readSuites[index - 1]?.number ?? 0))) {
    throw badPolicy(`the read suites of ${name} must each appear once, in the order of their numbers`);
  }
  if (!readSuites.includes(writeSuite)) throw badPolicy(`the write suite of ${name} must also be a read suite`);
  const minVersion = readNumber(minimum);
  if (minVersion === undefined || minVersion > version) {
    throw badPolicy(`the min-version of ${name} must be from 1 to the version of the policy`);
  }
  return Object.freeze({
    name,
    write: writeSuite.name,
    read: Object.freeze(readSuites.map((suite) => suite.name)),
    signed: signed === "yes",
    minVersion,
  });
}

function readNumber(digits: string | undefined): number | undefined {
  if (!digits || digits.startsWith("0")) return undefined;
  const value = Number(digits);
  return isVersionOrTime(value) ? value : undefined;
}
