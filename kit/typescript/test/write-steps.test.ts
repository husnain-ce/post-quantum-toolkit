// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { link } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { test, type TestContext } from "node:test";
import { disk, writeNew } from "../src/cli/files.ts";

function folder(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "hfc-steps-"));
  t.after(() => rmSync(dir, { recursive: true }));
  return dir;
}

function interrupt() {
  // Deliver to the writer's listener only. Bun can run other tests in this process.
  const listener = process.listeners("SIGINT").at(-1);
  assert.ok(listener);
  listener("SIGINT");
}

function failure(code: string) {
  return Object.assign(new Error("disk error"), { code });
}

const steps = [
  "folder", "temp open", "temp stat", "temp write", "temp sync", "temp close", "temp check", "link",
  "copy open", "copy stat", "copy write", "copy sync", "copy close",
  "temp unlink", "rmdir", "final check",
];

for (const event of ["error", "readonly", "signal", "persistent error"]) {
  test(`${event} at each step of a write`, async (t) => {
    for (const step of steps) {
      const persistent = event === "persistent error";
      const code = event === "readonly" ? "EROFS" : "ENOSPC";
      if (persistent && !/ (stat|check)$/.test(step)) continue;
      const dir = folder(t);
      const path = join(dir, "result");
      let reached = false;
      function hit(name: string) {
        if (name !== step || (reached && !persistent)) return;
        reached = true;
        if (event === "signal") interrupt();
        else throw failure(code);
      }

      const io: typeof disk = {
        async folder(name) {
          hit("folder");
          return disk.folder(name);
        },
        async create(name, mode) {
          const role = name === path ? "copy " : "temp ";
          hit(role + "open");
          const file = await disk.create(name, mode);
          return {
            stat: new Proxy(file.stat.bind(file), {
              apply(target, receiver, args) {
                return Promise.resolve().then(() => {
                  hit(role + "stat");
                  return Reflect.apply(target, receiver, args);
                });
              },
            }),
            async writeFile(data) {
              if (step === role + "write" && event !== "signal") await file.writeFile("c");
              hit(role + "write");
              return file.writeFile(data);
            },
            async sync() {
              hit(role + "sync");
              return file.sync();
            },
            async close() {
              await file.close();
              hit(role + "close");
            },
          };
        },
        async stat(name) {
          hit(name === path ? "final check" : "temp check");
          return disk.stat(name);
        },
        async unlink(name) {
          if (name !== path) hit("temp unlink");
          return disk.unlink(name);
        },
        async rmdir(name) {
          hit("rmdir");
          return disk.rmdir(name);
        },
      };
      const before = process.listeners("SIGINT");
      await assert.rejects(writeNew([{ path, data: "complete", private: true }], async (temp, final) => {
        hit("link");
        if (step.startsWith("copy ")) throw failure("ENOTSUP");
        return link(temp, final);
      }, io), event === "signal" ? /interrupted/ : new RegExp(code), step);
      assert.ok(reached, step);
      assert.deepEqual(process.listeners("SIGINT"), before);
      const left = readdirSync(dir);
      if (persistent && !step.startsWith("temp ")) {
        assert.deepEqual(left, ["result"]);
        assert.equal(readFileSync(path, "utf8"), step === "copy stat" ? "" : "complete");
      } else if (persistent || (event !== "signal" && (step === "temp unlink" || step === "rmdir"))) {
        assert.equal(left.length, 1);
        const child = join(dir, left[0] ?? "");
        assert.match(basename(child), /^\.hfc-/);
        assert.deepEqual(readdirSync(child), step === "rmdir" ? [] : ["output"]);
        if (step !== "rmdir") assert.equal(readFileSync(join(child, "output"), "utf8"), step === "temp stat" ? "" : "complete");
      } else {
        assert.deepEqual(left, [], step);
      }
    }
  });
}

test("rollback finishes the other removal if one fails", async (t) => {
  const dir = folder(t);
  const key = join(dir, "key");
  const io = {
    ...disk,
    async unlink(name: string) {
      if (name === key) throw failure("EACCES");
      return disk.unlink(name);
    },
  };
  await assert.rejects(writeNew([
    { path: key, data: "one", private: true },
    { path: key + ".pub", data: "two", private: false },
  ], async (temp, path) => {
    await link(temp, path);
    if (path !== key) interrupt();
  }, io), /remaining files/);
  assert.deepEqual(readdirSync(dir), ["key"]);
});
