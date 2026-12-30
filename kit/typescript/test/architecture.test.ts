// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SOURCE = fileURLToPath(new URL("../src", import.meta.url));

/** The arrows of docs/architecture.md. `shared` holds errors, byte helpers and limits. */
const MAY_IMPORT: ReadonlyMap<string, readonly string[]> = new Map([
  ["shared", ["node:util"]],
  ["suites", ["shared", "node:crypto"]],
  ["format", ["shared"]],
  ["policy", ["shared", "suites"]],
  ["keys", ["shared", "suites"]],
  ["envelope", ["shared", "suites", "format", "policy", "keys"]],
  ["api", ["shared", "suites", "policy", "keys", "envelope"]],
  ["cli", ["api", "node:fs/promises", "node:path", "node:util"]],
]);

const files = readdirSync(SOURCE, { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".ts"));
const textOf = (file: string) => readFileSync(join(SOURCE, file), "utf8");
const moduleOf = (file: string) => (file.split(sep)[0] ?? "").replace(/\.ts$/, "");

test("each module imports only what the architecture allows", () => {
  assert.ok(files.length > 20);
  let seen = 0;
  for (const file of files) {
    const allowed = MAY_IMPORT.get(moduleOf(file));
    assert.ok(allowed, `${file} belongs to no known module`);
    const text = textOf(file);
    assert.doesNotMatch(text, /\bimport\s*\(|\brequire\s*\(/, `${file} imports at run time`);
    for (const [, target = ""] of text.matchAll(/^(?:import|export|\}).*?(?:from |import )"([^"]+)";$/gm)) {
      seen++;
      const name = target.startsWith(".") ? moduleOf(relative(SOURCE, join(SOURCE, dirname(file), target))) : target;
      assert.ok(name === moduleOf(file) || allowed.includes(name), `${file} must not import ${target}`);
    }
  }
  assert.ok(seen > 100, `only ${seen} imports were found`);
});

test("only suites calls cryptography, and nothing uses weak randomness", () => {
  for (const file of files) {
    const text = textOf(file);
    assert.doesNotMatch(text, /Math\.random/, file);
    if (moduleOf(file) !== "suites") assert.doesNotMatch(text, /globalThis|subtle|webcrypto/, file);
  }
});

test("source files name their licence and stay short", () => {
  for (const file of files) {
    const lines = textOf(file).split(/\r?\n/);
    const first = lines[0]?.startsWith("#!") ? lines[1] : lines[0];
    assert.equal(first, "// SPDX-License-Identifier: Apache-2.0 OR MIT", file);
    assert.ok(lines.length <= 300, `${file} has ${lines.length} lines`);
  }
});
