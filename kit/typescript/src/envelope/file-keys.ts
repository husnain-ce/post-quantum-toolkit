// SPDX-License-Identifier: Apache-2.0 OR MIT
import { VERSION_TEXT, concat, u16, utf8 } from "../shared/bytes.ts";
import type { Bytes } from "../shared/bytes.ts";
import type { Suite } from "../suites/index.ts";

export const FILE_KEY_LENGTH = 32;

/** The context string of the signature on a file. */
export const SIGNATURE_CONTEXT = utf8(`${VERSION_TEXT} file`);

export interface FileKeys {
  readonly headerKey: Bytes;
  /** `M` in the specification. It commits to the file key and to the whole header. */
  readonly tag: Bytes;
  readonly payloadKey: Bytes;
}

/** Section 5, step 5. The payload key hangs on the tag, and so on the header too. */
export function deriveFileKeys(suite: Suite, fileKey: Bytes, header: Uint8Array): FileKeys {
  const headerKey = suite.deriveKey(fileKey, utf8(`${VERSION_TEXT} header`));
  const tag = suite.authenticate(headerKey, header);
  const payloadKey = suite.deriveKey(fileKey, concat(utf8(`${VERSION_TEXT} payload`), tag));
  return { headerKey, tag, payloadKey };
}

/** Binds a wrapped file key to the suite and to the recipient it was made for. */
export function recipientInfo(suite: Suite, recipientId: Uint8Array): Bytes {
  return concat(utf8(`${VERSION_TEXT} recipient`), u16(suite.number), recipientId);
}
