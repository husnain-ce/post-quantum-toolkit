// SPDX-License-Identifier: Apache-2.0 OR MIT

export { DEFAULT_MAX_PLAINTEXT, fileLimit, inspect, open, seal } from "./envelope/index.ts";
export type {
  HeaderInfo,
  OpenOptions,
  OpenedFile,
  SealOptions,
  UnverifiedHeader,
  VerifiedHeader,
} from "./envelope/index.ts";
export {
  DecryptionKey,
  EncryptionKey,
  SigningKey,
  VerificationKey,
  generateDecryptionKey,
  generateSigningKey,
  parseDecryptionKey,
  parseEncryptionKey,
  parseSigningKey,
  parseVerificationKey,
} from "./keys/index.ts";
export { Policy, newPolicy, parsePolicy } from "./policy/index.ts";
export type { NewPurpose, PurposeRule } from "./policy/index.ts";
export { HybridFileError, UnsupportedRuntimeError } from "./shared/errors.ts";
export type { ErrorKind } from "./shared/errors.ts";
export { SUITE_NAMES } from "./suites/index.ts";
export type { SuiteName } from "./suites/index.ts";
