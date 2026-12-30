// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * What went wrong, in one word. The words are the same in the Go and Python
 * libraries.
 *
 * - `too-large`: the input is over the size limit.
 * - `bad-file`: the bytes do not follow the file format.
 * - `not-allowed`: the policy, or the list of trusted signers, says no.
 * - `no-key`: the file was not made for this decryption key.
 * - `failed`: a cryptographic check failed. It never says which one.
 * - `bad-key`, `bad-policy`, `bad-argument`: what the caller passed in is wrong.
 */
export type ErrorKind =
  | "too-large"
  | "bad-file"
  | "not-allowed"
  | "no-key"
  | "failed"
  | "bad-key"
  | "bad-policy"
  | "bad-argument";

/** Use `kind` to handle file, key, policy and argument errors. */
export class HybridFileError extends Error {
  override readonly name = "HybridFileError";
  readonly kind: ErrorKind;

  constructor(kind: ErrorKind, message: string) {
    super(message);
    this.kind = kind;
  }
}

/**
 * The runtime cannot do what the library needs. This is not a `HybridFileError`,
 * because no other file, key or policy would help.
 */
export class UnsupportedRuntimeError extends Error {
  override readonly name = "UnsupportedRuntimeError";

  constructor(problem: string) {
    super(`${problem} Use Node.js 24.8 or later, or Bun 1.4.2 or later.`);
  }
}
