// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { ReadableStream } from "node:stream/web";
import { test, type TestContext } from "node:test";
import * as hfc from "../../typescript/src/api.ts";
import { uploadHandler } from "./upload.mts";

const url = "http://127.0.0.1/upload";
const limit = 1_048_576;

async function setup(t: TestContext) {
  const server = await mkdtemp(join(tmpdir(), "upload-"));
  t.after(() => rm(server, { recursive: true, force: true }));
  const files = join(server, "files");
  await mkdir(files, { mode: 0o700 });
  const offline = await hfc.generateDecryptionKey("hybrid-x25519");
  const policy = hfc.newPolicy([{ name: "upload", suite: offline.suite, signed: false }]);
  await writeFile(join(server, "policy"), policy.toString());
  await writeFile(join(server, "recipient.pub"), offline.publicKey.toString());
  return { server, files, offline, policy, handle: await uploadHandler(server) };
}

function post(body: Uint8Array | ReadableStream<Uint8Array>, length?: string) {
  const headers = new Headers({ "Content-Type": "application/octet-stream" });
  if (length !== undefined) headers.set("Content-Length", length);
  return new Request(url, { method: "POST", headers, body, duplex: "half" });
}

test("the offline owner can open a full upload from the server copy", async (t) => {
  const { server, files, offline, policy, handle } = await setup(t);
  const bytes = new Uint8Array(limit).fill(42);
  bytes[limit - 1] = 3;
  const request = post(new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.subarray(0, 73));
      controller.enqueue(bytes.subarray(73));
      controller.close();
    },
  }), String(limit));
  request.headers.set("Content-Disposition", 'attachment; filename="../policy"');
  const response = await handle(request);
  assert.equal(response.status, 201);
  const name = await response.text();
  assert.match(name, /^[0-9a-f-]{36}\.hfc$/);
  assert.deepEqual(await readdir(files), [name]);
  assert.equal((await stat(join(files, name))).mode & 0o777, 0o600);

  // Everything left on the server is public configuration or ciphertext.
  assert.deepEqual((await readdir(server)).sort(), ["files", "policy", "recipient.pub"]);
  assert.equal(await readFile(join(server, "policy"), "utf8"), policy.toString());
  const publicText = await readFile(join(server, "recipient.pub"), "utf8");
  assert.equal(publicText, offline.publicKey.toString());
  await assert.rejects(hfc.parseDecryptionKey(publicText), { kind: "bad-key" });
  const file = await readFile(join(files, name));
  const other = await hfc.generateDecryptionKey(offline.suite);
  const options = { purpose: "upload", policy };
  await assert.rejects(hfc.open(file, { ...options, key: other }), { kind: "no-key" });
  const opened = await hfc.open(file, { ...options, key: offline });
  assert.deepEqual(opened.header.recipientIds, [offline.id]);
  assert.deepEqual(opened.plaintext, bytes);
});

test("oversize stops the source, including absent or false lengths", { timeout: 5000 }, async (t) => {
  const { handle, files } = await setup(t);
  for (const length of [undefined, "1", String(limit + 1)]) {
    let pulls = 0;
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        if (pulls > 2) return controller.error(new Error("read past the limit"));
        controller.enqueue(new Uint8Array(pulls === 1 ? limit : 1));
      },
      cancel() {
        cancelled = true;
        return new Promise<void>(() => {}); // No acknowledgement from the source.
      },
    }, { highWaterMark: 0 });
    assert.equal((await handle(post(stream, length))).status, 413);
    assert.equal(pulls, length === String(limit + 1) ? 0 : 2);
    assert.equal(cancelled, true);
  }
  assert.deepEqual(await readdir(files), []);
});

test("a slow body holds the only slot until it finishes", async (t) => {
  const { files, handle, policy, offline } = await setup(t);
  const gate = Promise.withResolvers<void>();
  const slow = post(new ReadableStream<Uint8Array>({
    async pull(controller) {
      await gate.promise;
      controller.close();
    },
  }));
  const first = handle(slow);
  assert.equal((await handle(post(new Uint8Array(2)))).status, 503);
  gate.resolve();
  const response = await first;
  assert.equal(response.status, 201);
  const file = await readFile(join(files, await response.text()));
  const opened = await hfc.open(file, { policy, purpose: "upload", key: offline });
  assert.equal(opened.plaintext.length, 0);
  assert.equal((await handle(post(new Uint8Array(3)))).status, 201);
  assert.equal((await readdir(files)).length, 2);
});

test("bad requests and failed writes publish nothing", async (t) => {
  const { handle, files } = await setup(t);
  assert.equal((await handle(new Request(url))).status, 405);
  const consumed = post(new Uint8Array(1));
  await consumed.arrayBuffer();
  assert.equal((await handle(consumed)).status, 400);
  for (const length of ["2", "-1", "1e0"]) {
    assert.equal((await handle(post(new Uint8Array(1), length))).status, 400);
  }
  const broken = new ReadableStream<Uint8Array>({
    pull(controller) { controller.error(new Error("disconnected")); },
  });
  assert.equal((await handle(post(broken))).status, 400);
  assert.deepEqual(await readdir(files), []);
  await rm(files, { recursive: true });
  const response = await handle(post(new Uint8Array(1)));
  assert.equal(response.status, 500);
  assert.equal(await response.text(), "");
});

test("a disconnect releases the slot even during a pending read", { timeout: 5000 }, async (t) => {
  const { handle, files } = await setup(t);
  const client = new AbortController();
  const request = new Request(url, {
    method: "POST", duplex: "half", body: new ReadableStream<Uint8Array>(), signal: client.signal,
  });
  const waiting = handle(request);
  client.abort();
  assert.equal((await waiting).status, 400);
  assert.deepEqual(await readdir(files), []);
  assert.equal((await handle(post(new Uint8Array(1)))).status, 201);
});

test("an invalid public key or a policy requiring signing stops setup", async (t) => {
  const { server, offline } = await setup(t);
  const key = join(server, "recipient.pub");
  await writeFile(key, "bad");
  await assert.rejects(uploadHandler(server), { kind: "bad-key" });
  await writeFile(key, offline.publicKey.toString());
  const signed = hfc.newPolicy([{ name: "upload", suite: offline.suite, signed: true }]);
  await writeFile(join(server, "policy"), signed.toString());
  await assert.rejects(uploadHandler(server), /policy/);
});

// Stop a separate process at real filesystem boundaries. No exception
// unwinding or finally block can tidy up after these exits.
const stopUpload = `
  import fs from "node:fs/promises";
  import { syncBuiltinESMExports } from "node:module";
  const [, source, directory, point] = process.argv;
  const stop = name => { if (point === name) process.exit(23); };
  const { open, link, unlink } = fs;
  fs.open = async (...args) => {
    const file = await open(...args);
    stop("create");
    for (const name of ["writeFile", "sync", "close"]) {
      const operation = file[name].bind(file);
      file[name] = async (...args) => {
        if (name === "writeFile" && point === "partial") {
          await operation(args[0].subarray(0, 37));
          stop("partial");
        }
        await operation(...args);
        stop(name);
      };
    }
    return file;
  };
  fs.link = async (...args) => { await link(...args); stop("link"); };
  fs.unlink = async (...args) => {
    if (point === "cleanup failure") throw new Error("cleanup failed");
    await unlink(...args);
    stop("unlink");
  };
  syncBuiltinESMExports();
  const { uploadHandler } = await import(source);
  const handle = await uploadHandler(directory);
  const reply = await handle(new Request("http://127.0.0.1/", { method: "POST", body: "sample" }));
  process.exit(reply.status === 201 ? 0 : 1);
`;

test("a stopped upload leaves only complete files in the inbox", async (t) => {
  const source = new URL("./upload" + extname(import.meta.url), import.meta.url);
  for (const point of ["create", "partial", "writeFile", "sync", "close", "link", "unlink", "cleanup failure"]) {
    const { server, files, policy, offline } = await setup(t);
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", stopUpload, source.href, server, point],
      { timeout: 15000 });
    assert.equal(child.status, point === "cleanup failure" ? 0 : 23, point + " " + child.stderr);
    const published = ["link", "unlink", "cleanup failure"].includes(point);
    const names = await readdir(files);
    assert.equal(names.length, published ? 1 : 0, point);
    for (const name of names) {
      assert.match(name, /\.hfc$/);
      const opened = await hfc.open(await readFile(join(files, name)), { policy, purpose: "upload", key: offline });
      assert.equal(new TextDecoder().decode(opened.plaintext), "sample");
    }
  }
});
