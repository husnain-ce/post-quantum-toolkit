#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0 OR MIT
import { HybridFileError } from "./api.ts";
import { refuseSecrets, UsageError } from "./cli/arguments.ts";
import { COMMANDS, explain, USAGE, VERSION } from "./cli/commands.ts";

/** 0 is success, 1 a failure and 2 wrong use. */
async function run(args: readonly string[]): Promise<0 | 1 | 2> {
  try {
    refuseSecrets(args);
    const [name = "", ...rest] = args;
    if (name === "--help" || name === "-h" || name === "help") {
      process.stdout.write(USAGE);
      return 0;
    }
    if (name === "--version" && rest.length === 0) {
      process.stdout.write(`${VERSION}\n`);
      return 0;
    }
    const command = COMMANDS.get(name);
    if (command === undefined) throw new UsageError(name === "" ? "Give a command." : "This command is unknown.");
    if (rest.length === 1 && (rest[0] === "-h" || rest[0] === "--help")) {
      process.stdout.write(USAGE);
      return 0;
    }
    process.stdout.write(await command(rest));
    return 0;
  } catch (error) {
    if (error instanceof UsageError) {
      process.stderr.write(`hfc: ${error.message}\n\n${USAGE}`);
      return 2;
    }
    process.stderr.write(`hfc: ${explain(error)}\n`);
    return error instanceof HybridFileError && error.kind === "bad-argument" ? 2 : 1;
  }
}

process.exitCode = await run(process.argv.slice(2));
