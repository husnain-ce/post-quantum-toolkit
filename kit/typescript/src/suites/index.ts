// SPDX-License-Identifier: Apache-2.0 OR MIT
import { HybridFileError } from "../shared/errors.ts";
import { HYBRID_P384, HYBRID_X25519, PURE_1024 } from "./parts.ts";
import { makeSuite } from "./suite.ts";
import type { Suite, SuiteName } from "./suite.ts";

export { aeadOpen, aeadSeal, equalInConstantTime, randomBytes, sha256 } from "./primitives.ts";
export type { KeyRules, Suite, SuiteName } from "./suite.ts";

const SUITES: readonly Suite[] = [
  makeSuite(1, "hybrid-x25519", HYBRID_X25519),
  makeSuite(2, "hybrid-p384", HYBRID_P384),
  makeSuite(3, "pure-1024", PURE_1024),
];

/** The names of the suites, in the order of their numbers. */
export const SUITE_NAMES: readonly SuiteName[] = Object.freeze(SUITES.map(({ name }) => name));

// Names and numbers come from files that may be hostile. Searching the list,
// instead of looking up a property, keeps "constructor" from being found.
export function suiteByName(name: string): Suite | undefined {
  return SUITES.find((candidate) => candidate.name === name);
}

export function requireSuite(name: string): Suite {
  const suite = suiteByName(name);
  if (!suite) throw new HybridFileError("bad-argument", `The suite must be one of ${SUITE_NAMES.join(", ")}.`);
  return suite;
}

export function suiteByNumber(number: number): Suite | undefined {
  return SUITES.find((candidate) => candidate.number === number);
}
