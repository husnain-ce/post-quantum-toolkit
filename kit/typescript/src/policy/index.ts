// SPDX-License-Identifier: Apache-2.0 OR MIT
import { isBytes, toHex } from "../shared/bytes.ts";
import { HybridFileError } from "../shared/errors.ts";
import { isPurposeName } from "../shared/limits.ts";
import { randomBytes, requireSuite } from "../suites/index.ts";
import type { SuiteName } from "../suites/index.ts";
import { parsePolicyText } from "./parser.ts";
import type { PolicyFields, PurposeRule } from "./parser.ts";

export type { PurposeRule } from "./parser.ts";

/** The rules of a program: which suites it may write and read, for each purpose. */
export class Policy {
  /** 64 hex digits, the same for every version of this policy. */
  readonly id: string;
  readonly version: number;
  readonly #rules: ReadonlyMap<string, PurposeRule>;

  private constructor(fields: PolicyFields) {
    this.id = fields.id;
    this.version = fields.version;
    this.#rules = fields.rules;
    Object.freeze(this);
  }

  /** @internal */
  static from(fields: PolicyFields): Policy {
    return new Policy(fields);
  }

  /** The names of all purposes, in the order of the document. */
  get purposes(): readonly string[] {
    return [...this.#rules.keys()];
  }

  rule(purpose: string): PurposeRule | undefined {
    return this.#rules.get(purpose);
  }

  /** The document, without comments. Save this. */
  toString(): string {
    const lines = [...this.#rules.values()].map(
      ({ name, write, read, signed, minVersion }) =>
        `purpose ${name} write=${write} read=${read.join(",")} signed=${signed ? "yes" : "no"} min-version=${minVersion}`,
    );
    return ["hfc0 policy", `id ${this.id}`, `version ${this.version}`, ...lines, ""].join("\n");
  }
}

/** Reads a policy document. Throws `bad-policy` if any rule of the format is broken. */
export function parsePolicy(document: string | Uint8Array): Policy {
  if (typeof document !== "string" && !isBytes(document)) {
    throw new HybridFileError("bad-argument", "A policy document must be a string or a Uint8Array.");
  }
  return Policy.from(parsePolicyText(document));
}

/** One purpose of a policy that is about to be made. */
export interface NewPurpose {
  readonly name: string;
  /** Files for this purpose are written, and may be read, in this suite. */
  readonly suite: SuiteName;
  readonly signed: boolean;
}

/** Makes version 1 of a policy with a fresh random ID. */
export function newPolicy(purposes: readonly NewPurpose[]): Policy {
  if (!Array.isArray(purposes)) throw new HybridFileError("bad-argument", "Give a list of purposes.");
  const lines = [];
  for (const purpose of purposes) {
    // Check before formatting. Otherwise a missing name becomes "undefined" and "no" becomes yes.
    const { name, suite, signed } = purpose ?? {};
    if (!isPurposeName(name)) {
      throw new HybridFileError(
        "bad-argument",
        "Use 1 to 63 characters from a-z, 0-9, dot, underscore or hyphen for the purpose, starting with a letter or digit.",
      );
    }
    if (typeof signed !== "boolean") throw new HybridFileError("bad-argument", "Set signed to true or false.");
    requireSuite(suite);
    lines.push(`purpose ${name} write=${suite} read=${suite} signed=${signed ? "yes" : "no"} min-version=1`);
  }
  return parsePolicy(["hfc0 policy", `id ${toHex(randomBytes(32))}`, "version 1", ...lines].join("\n"));
}
