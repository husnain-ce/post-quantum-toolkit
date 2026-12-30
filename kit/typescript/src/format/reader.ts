// SPDX-License-Identifier: Apache-2.0 OR MIT
import { compareBytes } from "../shared/bytes.ts";
import { HybridFileError } from "../shared/errors.ts";
import { isPurposeName, isVersionOrTime } from "../shared/limits.ts";
import { FORMAT_VERSION, ID_LENGTH, MAGIC, MAX_RECIPIENTS, WRAPPED_LENGTH } from "./header.ts";
import type { Entry, Header } from "./header.ts";
import { plaintextLengthOf } from "./records.ts";

/** The lengths that depend on the suite. The caller knows them, not this module. */
export interface Lengths {
  readonly enc: number;
  readonly tag: number;
  readonly signature: number;
}

/** The parts of a file, as views of its bytes. Nothing in here has been verified. */
export interface ParsedFile {
  readonly header: Header;
  readonly headerBytes: Uint8Array;
  readonly tag: Uint8Array;
  readonly records: Uint8Array;
  readonly plaintextLength: number;
  /** Everything that a signature covers. */
  readonly body: Uint8Array;
  readonly signature: Uint8Array | undefined;
}

function bad(problem: string): HybridFileError {
  return new HybridFileError("bad-file", `This is not a valid file: ${problem}.`);
}

/** Takes bytes from the front and refuses to run past the end. */
class Cursor {
  readonly #bytes: Uint8Array;
  #at = 0;

  constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  get position(): number {
    return this.#at;
  }

  take(length: number): Uint8Array {
    const end = this.#at + length;
    if (end > this.#bytes.length) throw bad("it ends too early");
    const part = this.#bytes.subarray(this.#at, end);
    this.#at = end;
    return part;
  }

  integer(length: 1 | 2): number {
    return this.take(length).reduce((value, byte) => value * 256 + byte, 0);
  }

  versionOrTime(what: string): number {
    const part = this.take(8);
    // Even after rounding, a u64 of 2^53 or more is outside the safe range.
    const value = Number(new DataView(part.buffer, part.byteOffset, 8).getBigUint64(0));
    if (!isVersionOrTime(value)) throw bad(`the ${what} is out of range`);
    return value;
  }
}

/** Reads the structure, by section 7, step 2, of the specification. */
export function parseFile(file: Uint8Array, lengthsOf: (suite: number) => Lengths | undefined): ParsedFile {
  const cursor = new Cursor(file);
  if (compareBytes(cursor.take(MAGIC.length), MAGIC) !== 0) throw bad("it does not start with HFC");
  if (cursor.integer(1) !== FORMAT_VERSION) throw bad("its format version is unknown");
  const suite = cursor.integer(2);
  const lengths = lengthsOf(suite);
  if (lengths === undefined) throw bad("its suite is unknown");

  const header: Header = {
    suite,
    policyId: cursor.take(ID_LENGTH),
    policyVersion: cursor.versionOrTime("policy version"),
    time: cursor.versionOrTime("time"),
    purpose: readPurpose(cursor),
    signerId: readSignerId(cursor),
    entries: readEntries(cursor, lengths.enc),
  };
  const headerBytes = file.subarray(0, cursor.position);
  const tag = cursor.take(lengths.tag);

  const signed = header.signerId !== undefined;
  const bodyEnd = file.length - (signed ? lengths.signature : 0);
  const plaintextLength = plaintextLengthOf(bodyEnd - cursor.position);
  if (plaintextLength === undefined) throw bad("its length does not fit its records");
  return {
    header,
    headerBytes,
    tag,
    records: file.subarray(cursor.position, bodyEnd),
    plaintextLength,
    body: file.subarray(0, bodyEnd),
    signature: signed ? file.subarray(bodyEnd) : undefined,
  };
}

function readPurpose(cursor: Cursor): string {
  const bytes = cursor.take(cursor.integer(1));
  // One character for each byte, so nothing can be merged or lost before the check.
  const name = String.fromCharCode(...bytes);
  if (!isPurposeName(name)) throw bad("its purpose is not a valid name");
  return name;
}

function readSignerId(cursor: Cursor): Uint8Array | undefined {
  const signed = cursor.integer(1);
  if (signed > 1) throw bad("its signed byte is neither 0 nor 1");
  return signed === 1 ? cursor.take(ID_LENGTH) : undefined;
}

function readEntries(cursor: Cursor, encLength: number): readonly Entry[] {
  const count = cursor.integer(2);
  if (count < 1 || count > MAX_RECIPIENTS) throw bad(`it must have 1 to ${MAX_RECIPIENTS} recipients`);
  const entries: Entry[] = [];
  for (let index = 0; index < count; index++) {
    const recipientId = cursor.take(ID_LENGTH);
    const previous = entries.at(-1);
    if (previous !== undefined && compareBytes(previous.recipientId, recipientId) >= 0) {
      throw bad("its recipients are not in rising order");
    }
    entries.push({ recipientId, enc: cursor.take(encLength), wrapped: cursor.take(WRAPPED_LENGTH) });
  }
  return entries;
}
