// SPDX-License-Identifier: Apache-2.0 OR MIT
// Opens film.html in a local headless Chromium and hands out frames as PNG files.
// CHROMIUM and FFMPEG name the two programs. Taken from docs/film/frames.mjs.
import { spawn } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";

const pause = (ms, value) => new Promise((done) => setTimeout(done, ms, value));

async function browser(profile) {
  const child = spawn(process.env.CHROMIUM ?? "chromium", ["--headless", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--no-first-run", "--hide-scrollbars", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  const url = await new Promise((done, fail) => {
    let said = "";
    child.once("error", fail);
    child.once("exit", () => fail(new Error(`the browser stopped: ${said}`)));
    child.stderr.on("data", (d) => { said += d; const m = said.match(/ws:\/\/127\.0\.0\.1\S+/); if (m) done(m[0]); });
  });
  const socket = new WebSocket(url);
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = fail; });
  let id = 0;
  const waiting = new Map();
  socket.onmessage = ({ data }) => { const m = JSON.parse(data); waiting.get(m.id)?.(m); waiting.delete(m.id); };
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => {
    waiting.set(++id, (m) => (m.error ? fail(new Error(`${method}: ${m.error.message}`)) : done(m.result)));
    socket.send(JSON.stringify({ id, method, params, sessionId }));
  });
  return { send, close: () => child.kill() };
}

async function tab({ send }, page, run) {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const value = async (expression) => {
    const { result, exceptionDetails: wrong } = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, sessionId);
    if (wrong) throw new Error(wrong.exception?.description ?? wrong.text);
    return result.value;
  };
  await send("Page.navigate", { url: page.href }, sessionId);
  // An answer from the page that is going away is lost, so ask again and again.
  for (let tries = 0; ; tries++) {
    if (tries > 200) throw new Error(`${page.href} did not load`);
    if (await Promise.race([value(`document.readyState === "complete" && typeof shoot === "function"`).catch(() => false), pause(500, false)])) break;
    await pause(50);
  }
  await value(`load(${run})`);
  return value;
}

// Saves each second of times to the path that name(n) gives. blur: soften fast movement.
// base: the folder with film.html. data: what the page is given, run.json if left out.
export async function shoot({ profile, tabs, times, name, blur, base = import.meta.url, data }) {
  const run = data ?? (await readFile(new URL("run.json", base), "utf8"));
  const program = await browser(profile);
  try {
    let next = 0;
    const work = async () => {
      const value = await tab(program, new URL("film.html", base), run);
      for (let n; (n = next++) < times.length; ) {
        const data = await value(`shoot(${times[n]}, ${Boolean(blur)})`);
        await writeFile(name(n), Buffer.from(data.split(",")[1], "base64"));
      }
    };
    await Promise.all(Array.from({ length: Math.min(tabs, times.length) }, work));
  } finally {
    program.close();
    await pause(300);
  }
}

export function ffmpeg(...args) {
  return new Promise((done, fail) => spawn(process.env.FFMPEG ?? "ffmpeg", ["-y", "-loglevel", "error", ...args], { stdio: "inherit" })
    .once("error", fail).once("exit", (code) => (code ? fail(new Error(`ffmpeg: exit ${code}`)) : done())));
}
