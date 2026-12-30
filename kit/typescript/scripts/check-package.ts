// SPDX-License-Identifier: Apache-2.0 OR MIT

// node scripts/check-package.ts [--unpacked] [another runtime ...]
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const unpacked = process.argv[2] === "--unpacked";
const runtimes = [process.execPath, ...process.argv.slice(unpacked ? 3 : 2)];

function run(command: string, args: readonly string[], cwd: string, status = 0): { stdout: string; stderr: string } {
  const result = spawnSync(command, args, { cwd, encoding: "utf8" });
  if (result.error) throw result.error;
  assert.equal(result.status, status, `${command} ${args.join(" ")}\n${result.stdout}${result.stderr}`);
  return result;
}

// Windows installs npm.cmd. Run its JavaScript entry point directly so
// that a space in the checkout never requires a command shell.
function npm(args: readonly string[], cwd: string): string {
  if (process.platform !== "win32") return run("npm", args, cwd).stdout;
  const cli = join(dirname(process.execPath), "node_modules/npm/bin/npm-cli.js");
  return run(process.execPath, [cli, ...args], cwd).stdout;
}

function prepare(folder: string): string {
  const args = ["pack", "--offline", "--json", "--ignore-scripts", "--pack-destination", folder];
  const [packed] = JSON.parse(npm(args, root));
  const listed = packed.files.map((file: { path: string }) => file.path.replaceAll(sep, "/")).sort();
  const sources = readdirSync(join(root, "src"), { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".ts"));
  const built = sources.flatMap((name) =>
    [".js", ".d.ts"].map((end) => `dist/${name.replaceAll(sep, "/").replace(/\.ts$/, end)}`));
  assert.deepEqual(listed, [...built, "LICENSE-APACHE", "LICENSE-MIT", "README.md", "package.json"].sort());
  console.log(`package: ${listed.length} files, ${packed.size} bytes packed`);
  const archive = join(folder, packed.filename);
  if (unpacked) {
    // Package self references exercise exports and declarations without an npm install.
    run("tar", ["-xzf", archive], folder);
    return join(folder, "package");
  }
  const project = join(folder, "project");
  mkdirSync(project);
  writeFileSync(join(project, "package.json"), '{ "private": true, "type": "module" }\n');
  npm(["install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", archive], project);
  return project;
}

function checkExample(project: string): void {
  const pkg = unpacked ? project : join(project, "node_modules/hybrid-file-crypto");
  const readme = readFileSync(join(pkg, "README.md"), "utf8").replaceAll("\r\n", "\n");
  const code = /```js\n(.+?)```/s.exec(readme)?.[1];
  const expected = /```text\n(.+?)```/s.exec(readme)?.[1];
  assert.ok(code && expected, "the README has no example");
  const commands = [...readme.matchAll(/^    \.\/node_modules\/\.bin\/hfc (.+)$/gm)];
  assert.equal(commands.length, 5);
  const bin = JSON.parse(readFileSync(join(pkg, "package.json"), "utf8")).bin.hfc;
  // npm's Windows bin shim is a shell script, so Node cannot run it as JS.
  const hfc = unpacked || process.platform === "win32" ? join(pkg, bin) : join(project, "node_modules/.bin/hfc");
  for (const runtime of runtimes) {
    const cwd = mkdtempSync(join(project, "example-"));
    writeFileSync(join(cwd, "example.mjs"), code);
    assert.equal(run(runtime, ["example.mjs"], cwd).stdout, expected);
    for (const [, args = ""] of commands) {
      const { stdout } = run(runtime, [hfc, ...args.split(" ")], cwd);
      if (args.startsWith("inspect ")) assert.match(stdout, /^Not verified\./);
    }
    assert.equal(readFileSync(join(cwd, "copy.mjs"), "utf8"), code);
    console.log(`README: example and 5 commands passed on ${runtime}`);
  }
  const old = process.env["OLD_NODE"];
  if (!old) {
    console.log("SKIP old runtime rejection (OLD_NODE is unset)");
    return;
  }
  const { stderr } = run(old, [hfc, "keygen", "signing", "--suite", "pure-1024", "--out", "old"], project, 1);
  assert.match(stderr, /^hfc: This runtime does not offer ML-KEM and ML-DSA.*Use Node\.js 24\.8 or later/m);
  console.log(`old runtime: ${old} is refused`);
}

/** A program in strict TypeScript that checks the published types, without Node's own. */
function checkTypes(project: string): void {
  const program = `
    import { DecryptionKey, inspect, newPolicy, open, parseDecryptionKey, seal } from "hybrid-file-crypto";
    import type { SuiteName, VerifiedHeader } from "hybrid-file-crypto";
    const suite: SuiteName = "pure-1024";
    export const key: DecryptionKey = await parseDecryptionKey("");
    const policy = newPolicy([{ name: "a", suite, signed: false }]);
    const file = await seal(new Uint8Array(), { policy, purpose: "a", recipients: [key.publicKey] });
    const opened = await open(file, { policy, purpose: "a", key });
    const bytes: ArrayBuffer = opened.plaintext.buffer;
    const header = inspect(file);
    const verified: false = header.verified;
    // @ts-expect-error Only open returns a verified header.
    const trusted: VerifiedHeader = header;
    // @ts-expect-error A recipient cannot verify a signature.
    await open(file, { policy, purpose: "a", key, trustedSigners: [key.publicKey] });
    // @ts-expect-error A public key is not a secret key.
    export const wrong: DecryptionKey = key.publicKey;
    // @ts-expect-error Internal functions are not in the types.
    DecryptionKey.from;
  `;
  writeFileSync(join(project, "program.ts"), program);
  const compiler = join(root, "node_modules/typescript/bin/tsc");
  for (const [module, resolution] of [["nodenext", "nodenext"], ["esnext", "bundler"]] as const) {
    const options = ["--noEmit", "--strict", "--target", "es2024", "--module", module, "--typeRoots", "./empty"];
    run(process.execPath, [compiler, ...options, "--moduleResolution", resolution, "program.ts"], project);
  }
  console.log("types: a strict program compiles against them");
}

const folder = mkdtempSync(join(tmpdir(), "hfc-package-"));
try {
  const project = prepare(folder);
  checkTypes(project);
  checkExample(project);
} finally {
  rmSync(folder, { recursive: true, force: true });
}
