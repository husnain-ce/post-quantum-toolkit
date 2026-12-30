// SPDX-License-Identifier: Apache-2.0 OR MIT
export { MAX_RECIPIENTS, encodeHeader } from "./header.ts";
export type { Entry, Header } from "./header.ts";
export { parseFile } from "./reader.ts";
export type { Lengths, ParsedFile } from "./reader.ts";
export {
  MAX_PLAINTEXT,
  NONCE_LENGTH,
  PIECE_LENGTH,
  RECORD_OVERHEAD,
  associatedData,
  fileLimit,
  pieceCount,
  recordAt,
} from "./records.ts";
