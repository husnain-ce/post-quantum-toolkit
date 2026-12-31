// SPDX-License-Identifier: Apache-2.0 OR MIT
import { parseArgs } from "node:util";

/** The command was typed wrongly. The program then ends with code 2. */
export class UsageError extends Error {}

export interface Shape {
  /** Options that must appear exactly once. */
  readonly one?: readonly string[];
  /** Options that may appear once. */
  readonly optional?: readonly string[];
  /** Options that may appear any number of times. */
  readonly many?: readonly string[];
  readonly flags?: readonly string[];
  /** What the plain words after the command mean, in order. */
  readonly words?: readonly string[];
}

/** The options of one command, after their number has been checked. */
export class Arguments {
  readonly #values: ReadonlyMap<string, readonly string[]>;
  readonly #flags: ReadonlySet<string>;
  readonly words: readonly string[];

  constructor(argv: readonly string[], shape: Shape) {
    const { one = [], optional = [], many = [], flags = [], words = [] } = shape;
    const { tokens, positionals } = split(argv, [...one, ...optional, ...many], flags);
    const values = new Map<string, string[]>();
    const seen = new Set<string>();
    for (const token of tokens) {
      if (token.kind !== "option") continue;
      if (token.value === "") throw new UsageError(`Give a nonempty value for --${token.name}.`);
      if (seen.has(token.name) && !many.includes(token.name)) {
        throw new UsageError(`--${token.name} may be given only once.`);
      }
      seen.add(token.name);
      if (token.value !== undefined) values.set(token.name, [...(values.get(token.name) ?? []), token.value]);
    }
    for (const name of one) if (!values.has(name)) throw new UsageError(`--${name} is missing.`);
    if (positionals.length !== words.length || positionals.includes("")) {
      throw new UsageError(words.length === 0 ? "There is a word too many." : `Give exactly: ${words.join(" ")}.`);
    }
    this.#values = values;
    this.#flags = seen;
    this.words = positionals;
  }

  get(name: string): string {
    return this.find(name) ?? "";
  }

  find(name: string): string | undefined {
    return this.#values.get(name)?.[0];
  }

  all(name: string): readonly string[] {
    return this.#values.get(name) ?? [];
  }

  has(flag: string): boolean {
    return this.#flags.has(flag);
  }
}

function split(argv: readonly string[], names: readonly string[], flags: readonly string[]) {
  const options = Object.fromEntries([
    ...names.map((name) => [name, { type: "string" as const, multiple: true }]),
    ...flags.map((name) => [name, { type: "boolean" as const }]),
  ]);
  try {
    return parseArgs({ args: [...argv], options, allowPositionals: true, strict: true, tokens: true });
  } catch (error) {
    // Node adds advice about "--" that does not fit this command.
    const [first] = error instanceof Error ? error.message.split(". ") : ["The options are not valid"];
    throw new UsageError(`${first}.`);
  }
}

/**
 * Other users of the computer can see a command line, and shells remember it. Say
 * so without repeating the key, instead of failing to find a file of that name.
 */
export function refuseSecrets(argv: readonly string[]): void {
  const markers = ["secret-decryption.", "secret-signing.", "hfc0.secret-"];
  if (argv.some((word) => markers.some((marker) => word.includes(marker)))) {
    throw new UsageError(
      "Give a key file name. The key may now be in your shell history, so replace it.",
    );
  }
}
