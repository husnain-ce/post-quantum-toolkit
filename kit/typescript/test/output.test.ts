// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { link } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { writeNew } from "../src/cli/files.ts";

function folder(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "hfc-write-"));
  t.after(() => rmSync(dir, { recursive: true }));
  return dir;
}

function unavailable(code: string) {
  return async () => { throw Object.assign(new Error("link failed"), { code }); };
}

test("only missing link support leads to a second exclusive write", async (t) => {
  const dir = folder(t);
  const path = join(dir, "out");
  const output = { path, data: "complete", private: true };
  await assert.rejects(writeNew([output], unavailable("EIO")), /EIO/);
  assert.deepEqual(readdirSync(dir), []);
  for (const code of ["EPERM", "EACCES", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"]) {
    await writeNew([output], unavailable(code));
    assert.equal(readFileSync(path, "utf8"), "complete");
    rmSync(path);
  }
  await assert.rejects(writeNew([output], async () => {
    writeFileSync(path, "competing", { flag: "wx" });
    await unavailable("EPERM")();
  }), /exists already/);
  assert.equal(readFileSync(path, "utf8"), "competing");
  assert.deepEqual(readdirSync(dir), ["out"]);
});

test("an error during the exclusive copy removes both outputs", async (t) => {
  const dir = folder(t);
  let calls = 0;
  await assert.rejects(writeNew([
    { path: join(dir, "key"), data: "one", private: true },
    { path: join(dir, "key.pub"), private: false, get data() {
      if (++calls === 2) throw new Error("copy failed");
      return "two";
    } },
  ], unavailable("EPERM")));
  assert.equal(calls, 2);
  assert.deepEqual(readdirSync(dir), []);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  for (const copy of [true, false]) {
    test(`${sig} during ${copy ? "copy" : "staging"} leaves no files`, { skip: process.platform === "win32" }, (t) => {
      const dir = folder(t);
      const files = new URL("../src/cli/files.ts", import.meta.url).href;
      const code = `
        let reads = 0;
        const noLinks = async () => { throw Object.assign(new Error(), {code: "ENOTSUP"}); };
        import(${JSON.stringify(files)}).then(({writeNew}) => writeNew([
          {path: "key", data: "one", private: true},
          {path: "key.pub", private: false, get data() {
            if (++reads === ${copy ? 2 : 1}) process.kill(process.pid, "${sig}");
            return Buffer.alloc(1 << 20);
          }},
        ], ${copy ? "noLinks" : "undefined"})).catch(error => { console.error(error.message); process.exitCode = 1 });
      `;
      const result = spawnSync(process.execPath, ["-e", code], { cwd: dir, encoding: "utf8" });
      assert.deepEqual(readdirSync(dir), []);
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, /interrupted/i);
    });
  }
}

test("rollback keeps a replacement of the first file", async (t) => {
  for (const copy of [false, true]) {
    const dir = folder(t);
    const key = join(dir, "key");
    await assert.rejects(writeNew([
      { path: key, data: "ours", private: true },
      { path: key + ".pub", data: "second", private: false },
    ], async (temp, path) => {
      if (path === key) return copy ? unavailable("EPERM")() : link(temp, path);
      renameSync(key, key + ".moved");
      writeFileSync(key, "replacement", { flag: "wx" });
      return unavailable("ENOSPC")();
    }), /ENOSPC/);
    assert.deepEqual(readdirSync(dir).sort(), ["key", "key.moved"]);
    assert.equal(readFileSync(key, "utf8"), "replacement");
  }
});

test("a replacement before completion prevents success", async (t) => {
  const dir = folder(t);
  const path = join(dir, "out");
  await assert.rejects(writeNew([{ path, data: "ours", private: true }], async (temp, name) => {
    await link(temp, name);
    rmSync(path);
    writeFileSync(path, "replacement", { flag: "wx" });
  }), /Check the folder/);
  assert.equal(readFileSync(path, "utf8"), "replacement");
});
