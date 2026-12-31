// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkWindowsName, writeNew } from "../src/cli/files.ts";

const MAIN = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const folder = mkdtempSync(join(tmpdir(), "hfc-cli-"));
after(() => rmSync(folder, { recursive: true }));

function hfc(line: string, ...more: string[]) {
  const words = [...line.split(" ").filter(Boolean), ...more];
  const { status, stdout, stderr } = spawnSync(process.execPath, [MAIN, ...words], { cwd: folder, encoding: "utf8" });
  return { status, stdout, stderr };
}
function works(line: string): string {
  const result = hfc(line);
  assert.equal(result.status, 0, `${line}: ${result.stderr}`);
  return result.stdout;
}
const contentOf = (name: string) => readFileSync(join(folder, name));
const modeOf = (name: string) => statSync(join(folder, name)).mode & 0o777;

let signer: string | undefined;
before(() => {
  works("keygen encryption --suite hybrid-x25519 --out key");
  works("keygen encryption --suite hybrid-x25519 --out second");
  signer = /^ID ([0-9a-f]{64})$/m.exec(works("keygen signing --suite hybrid-x25519 --out signer"))?.[1];
  works("policy --purpose archive --suite hybrid-x25519 --signed --out policy");
  writeFileSync(join(folder, "in"), "content");
  works("seal --policy policy --purpose archive --to key.pub --to second.pub --sign signer --in in --out file");
});

test("make keys and a policy, seal, inspect and open", () => {
  const shown = works("inspect file");
  assert.match(shown, /^Not verified/);
  assert.match(shown, /^purpose +archive$/m);
  assert.equal(shown.match(/^recipient /gm)?.length, 2);
  const said = works("open --policy policy --purpose archive --key second --trust signer.pub --in file --out out");
  assert.ok(signer && said.includes(signer));
  assert.equal(contentOf("out").toString(), "content");
  if (process.platform !== "win32") {
    assert.equal(modeOf("key"), 0o600);
    assert.equal(modeOf("signer"), 0o600);
    assert.equal(modeOf("out"), 0o600);
  } else {
    console.log("SKIP POSIX mode checks on Windows");
  }
  assert.match(contentOf("key").toString(), /^hfc0\.secret-decryption\.hybrid-x25519\.[\w-]+\n$/);
  assert.match(contentOf("key.pub").toString(), /^hfc0\.public-encryption\./);
});

test("a wrong option is named in one sentence", () => {
  for (const [line, said] of [
    ["keygen encryption --nope", /^hfc: Unknown option '--nope'\.\n/],
    ["inspect --policy", /^hfc: [^\n]*--policy[^\n]*\.\n/],
  ] as const) {
    const { status, stdout, stderr } = hfc(line);
    assert.deepEqual([status, stdout], [2, ""]);
    assert.match(stderr, said);
    assert.doesNotMatch(stderr, /positional/);
  }
});

test("the ID of a key file", () => {
  for (const suite of ["hybrid-x25519", "hybrid-p384", "pure-1024"]) {
    const ids = ["encryption", "signing"].map((use) => {
      const made = works(`keygen ${use} --suite ${suite} --out ${suite}-${use}`);
      const shown = works(`id ${suite}-${use}`);
      assert.match(shown, /^[0-9a-f]{64}\n$/);
      assert.equal(works(`id ${suite}-${use}.pub`), shown);
      assert.ok(made.endsWith(`ID ${shown}`));
      for (const name of [`${suite}-${use}`, `${suite}-${use}.pub`]) {
        writeFileSync(join(folder, "noted"), `# mine\n\n${contentOf(name)}`, { mode: 0o600 });
        assert.equal(works("id noted"), shown);
      }
      return shown;
    });
    assert.notEqual(ids[0], ids[1]);
  }
  assert.ok(works("inspect file").includes(works("id key.pub")));
  for (const name of ["key", "key.pub", "signer", "signer.pub"]) {
    const text = contentOf(name).toString().slice(0, 70);
    writeFileSync(join(folder, "cut"), text, { mode: 0o600 });
    const { status, stdout, stderr } = hfc("id cut");
    assert.deepEqual([status, stdout], [1, ""]);
    assert.match(stderr, /\(bad-key\)/);
    assert.ok(!stderr.includes(text.slice(40)));
  }
  assert.equal(hfc("id policy").status, 1);
});

test("the version is that of the package", () => {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(works("--version"), `${version}\n`);
});

test("a secret key that others can read or change works with a warning", { skip: process.platform === "win32" }, () => {
  works("keygen encryption --suite hybrid-x25519 --out loose");
  works("policy --purpose archive --suite hybrid-x25519 --out plain-policy");
  works("seal --policy plain-policy --purpose archive --to loose.pub --in in --out loose-file");
  const open = (out: string) => hfc(`open --policy plain-policy --purpose archive --key loose --in loose-file --out ${out}`);
  assert.doesNotMatch(open("quiet").stderr, /Other users/);
  for (const mode of [0o644, 0o622]) {
    chmodSync(join(folder, "loose"), mode);
    const { status, stderr } = open(`warned-${mode}`);
    assert.equal(status, 0);
    assert.match(stderr, /Other users can read or change the secret key given with --key\. Make the file private with chmod 600\./);
  }
});

test("the final name stays absent until the file is complete", async () => {
  const name = "a file #1 %";
  await writeNew([{
    path: join(folder, name),
    private: true,
    get data() {
      assert.ok(!readdirSync(folder).includes(name));
      return "complete";
    },
  }]);
  assert.equal(contentOf(name).toString(), "complete");
});

test("a restrictive umask leaves no unreadable staging folder", { skip: process.platform === "win32" }, () => {
  // Change the mask in a child so other tests can still create files.
  const files = new URL("../src/cli/files.ts", import.meta.url).href;
  const code = `
    process.umask(0o400);
    import(${JSON.stringify(files)})
      .then(({ writeNew }) => writeNew([{ path: "secret", private: true, data: "bytes" }]))
      .catch(error => console.log(error.message));
  `;
  const before = readdirSync(folder).sort();
  const result = spawnSync(process.execPath, ["-e", code], { cwd: folder, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /0600/);
  assert.deepEqual(readdirSync(folder).sort(), before);
});

test("Windows names distinguish devices from ordinary paths", () => {
  const path = new URL("../../vectors/windows-names.json", import.meta.url);
  const cases = JSON.parse(readFileSync(path, "utf8"));
  for (const name of cases.refuse) {
    assert.throws(() => checkWindowsName(name), { message: cases.message }, name);
  }
  for (const name of cases.allow) checkWindowsName(name);
});

test("a competing writer keeps the name even after we start writing", async () => {
  const path = join(folder, "competing");
  await assert.rejects(writeNew([{
    path,
    private: false,
    get data() {
      writeFileSync(path, "other writer", { flag: "wx" });
      return "ours";
    },
  }]), /exists already/);
  assert.equal(contentOf("competing").toString(), "other writer");
});

test("a failure ends with 1 and leaves nothing", () => {
  const file = contentOf("file");
  file[file.length - 1] = (file.at(-1) ?? 0) ^ 1;
  writeFileSync(join(folder, "damaged"), file);
  const original = readdirSync(folder).sort();
  const failures = [
    "open --policy policy --purpose archive --key key --trust signer.pub --in damaged --out new",
    "open --policy policy --purpose archive --key key --in file --out new",
    "open --policy policy --purpose archive --key missing --in file --out new",
    "seal --policy policy --purpose other --to key.pub --sign signer --in in --out new",
    "seal --policy policy --purpose archive --to key --sign signer --in in --out new",
    "policy --purpose a --suite pure-1024 --out nowhere/policy",
    "inspect in",
  ];
  for (const line of failures) {
    const { status, stdout, stderr } = hfc(line);
    assert.equal(status, 1, `${line}: ${stderr}`);
    assert.equal(stdout, "");
    assert.match(stderr, /^hfc: .+\.( \([a-z-]+\))?$/m);
  }
  assert.deepEqual(readdirSync(folder).sort(), original);
});

test("no command replaces a file", () => {
  writeFileSync(join(folder, "taken"), "mine");
  writeFileSync(join(folder, "half.pub"), "mine");
  const lines = [
    "keygen encryption --suite pure-1024 --out taken",
    "keygen encryption --suite pure-1024 --out half",
    "policy --purpose a --suite pure-1024 --out taken",
    "seal --policy policy --purpose archive --to key.pub --sign signer --in in --out taken",
  ];
  for (const line of lines) {
    const { status, stderr } = hfc(line);
    assert.equal(status, 1);
    assert.match(stderr, /exists already/);
  }
  assert.equal(contentOf("taken").toString(), "mine");
  assert.equal(contentOf("half.pub").toString(), "mine");
  const names = readdirSync(folder);
  assert.ok(!names.includes("half") && !names.includes("taken.pub"));
  assert.ok(!names.some((name) => name.startsWith(".hfc-")));
});

test("wrong use ends with 2", () => {
  const lines = [
    "",
    "constructor",
    "keygen",
    "keygen both --suite pure-1024 --out x",
    "keygen encryption --suite aes --out x",
    "keygen encryption --suite pure-1024",
    "keygen encryption --suite pure-1024 --suite pure-1024 --out x",
    "keygen encryption --suite pure-1024 --out x --force",
    "policy --purpose Upper --suite pure-1024 --out x",
    "policy extra --purpose a --suite pure-1024 --out x",
    "seal --policy policy --purpose archive --in in --out x",
    "seal --policy policy --purpose archive --to key.pub --in in --out x",
    "inspect",
    "inspect a b",
  ];
  for (const line of lines) assert.equal(hfc(line).status, 2, line);
  assert.equal(hfc("--help").status, 0);
});

test("--trust is wrong use where the policy checks no signature", () => {
  works("policy --purpose plain --suite hybrid-x25519 --out plain");
  works("seal --policy plain --purpose plain --to key.pub --in in --out plain.hfc");
  const line = "open --policy plain --purpose plain --key key --in plain.hfc --out plain.out";
  const { status, stderr } = hfc(`${line} --trust signer.pub`);
  assert.equal(status, 2);
  assert.match(stderr, /Leave out the trusted signers\. \(bad-argument\)$/m);
  assert.ok(!readdirSync(folder).includes("plain.out"));
  works(line);
});

test("a secret key on the command line is refused and not repeated", () => {
  const secret = contentOf("key").toString().trim();
  const { status, stdout, stderr } = hfc("open --policy policy --purpose archive --in file --out x --key", secret);
  assert.equal(status, 2);
  assert.ok(!(stdout + stderr).includes(secret.slice(-20)));
});

test("a pasted key is caught before argument parsing even without the prefix", () => {
  for (const name of ["key", "signer"]) {
    const secret = contentOf(name).toString().trim().slice("hfc0.".length);
    for (const [line, value] of [
      ["inspect", secret], ["open", "--bad-" + secret], ["--help", secret],
      ["open --policy policy --purpose archive --in file --out x", "--key=" + secret],
      ["seal --policy policy --purpose archive --to key.pub --in in --out x --sign", secret],
    ] as const) {
      const { status, stdout, stderr } = hfc(line, value);
      assert.ok(!(stdout + stderr).includes(secret.slice(-20)));
      assert.equal(status, 2);
      assert.match(stderr, /shell history/);
    }
  }
});

test("shared command cases", () => {
  const path = new URL("../../vectors/command-cases.json", import.meta.url);
  const cases: { args: string[]; exit: number }[] = JSON.parse(readFileSync(path, "utf8"));
  assert.ok(cases.length);
  const mismatches = [];
  const before = readdirSync(folder).sort();
  for (const { args, exit } of cases) {
    const { status, stdout, stderr } = hfc("", ...args);
    if (status !== exit || !!stdout !== (exit === 0) || !!stderr !== (exit !== 0)) {
      mismatches.push({ args, status, exit });
    }
  }
  assert.deepEqual(mismatches, []);
  assert.deepEqual(readdirSync(folder).sort(), before);
});
