// SPDX-License-Identifier: Apache-2.0 OR MIT
// One active upload per handler. Only ciphertext reaches the store.
// For n bytes in k chunks we do O(n + k) work and keep O(limit) bytes.
import { randomUUID } from "node:crypto";
import { link, open, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { parseEncryptionKey, parsePolicy, seal } from "../../typescript/src/api.ts";

const limit = 1_048_576;

export async function uploadHandler(directory: string) {
  // Load authenticated local configuration once. The request cannot supply a key.
  const recipient = await parseEncryptionKey(await readFile(join(directory, "recipient.pub")));
  const policy = parsePolicy(await readFile(join(directory, "policy")));
  const rule = policy.rule("upload");
  if (!rule || rule.signed || rule.write !== recipient.suite) {
    throw new Error("Check the upload policy and recipient suite.");
  }

  let busy = false;
  return async function handle(request: Request): Promise<Response> {
    if (request.method !== "POST") return refuse(request, 405);
    if (busy) return refuse(request, 503);
    busy = true;
    try {
      const body = await readBody(request);
      if (body instanceof Response) return body;
      const file = await seal(body, {
        purpose: "upload", policy, recipients: [recipient], maxPlaintext: limit,
      });
      const name = await store(directory, file);
      return new Response(name, { status: 201 });
    } catch {
      // Paths, request data and library diagnostics stay out of the response.
      return new Response(null, { status: 500 });
    } finally {
      busy = false;
    }
  };
}

function refuse(request: Request, status: number): Response {
  // A broken peer might never acknowledge cancellation.
  void request.body?.cancel().catch(() => {});
  const headers = status === 405 ? { Allow: "POST" } : {};
  return new Response(null, { status, headers });
}

async function readBody(request: Request): Promise<Uint8Array | Response> {
  if (request.signal.aborted || request.bodyUsed) return refuse(request, 400);
  const header = request.headers.get("content-length");
  if (header !== null && !/^[0-9]+$/.test(header)) return refuse(request, 400);
  if (Number(header) > limit) return refuse(request, 413);

  // Use one bounded buffer even for a million one-byte chunks. Awaiting
  // each read lets the stream slow its source. Seal still needs all bytes.
  const data = new Uint8Array(limit);
  let used = 0;
  if (request.body) {
    if (request.body.locked) return new Response(null, { status: 400 });
    const reader = request.body.getReader();
    // Aborting a Request need not wake a pending read on its source.
    const cancel = () => { void reader.cancel().catch(() => {}); };
    request.signal.addEventListener("abort", cancel, { once: true });
    try {
      for (;;) {
        const { done, value: chunk } = await reader.read();
        if (done) break;
        if (!(chunk instanceof Uint8Array) || chunk.length > limit - used) {
          // Leaving a for-await loop waits for cancellation and can hold the slot.
          cancel();
          return new Response(null, { status: chunk instanceof Uint8Array ? 413 : 400 });
        }
        data.set(chunk, used);
        used += chunk.length;
      }
    } catch {
      return new Response(null, { status: 400 });
    } finally {
      request.signal.removeEventListener("abort", cancel);
      reader.releaseLock();
    }
  }
  if (request.signal.aborted || (header !== null && Number(header) !== used)) {
    return new Response(null, { status: 400 });
  }
  return data.subarray(0, used);
}

async function store(directory: string, file: Uint8Array): Promise<string> {
  // Both names come from the server. A hard link publishes the finished
  // file atomically and cannot replace an existing upload.
  const id = randomUUID();
  const name = id + ".hfc";
  // Keep partial writes and abandoned hard links outside the inbox.
  const pending = join(directory, ".upload-" + id);
  const out = await open(pending, "wx", 0o600);
  try {
    try {
      await out.writeFile(file);
      await out.sync();
    } finally {
      await out.close();
    }
    await link(pending, join(directory, "files", name));
  } finally {
    // Once linked, a retry could deliver a second copy. Report cleanup
    // trouble locally without turning that completed upload into a 500.
    await unlink(pending).catch(() => {
      console.warn("Check for unfinished upload cleanup beside the files directory.");
    });
  }
  return name;
}
