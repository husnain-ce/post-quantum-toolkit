// SPDX-License-Identifier: Apache-2.0 OR MIT
// Takes pictures of a page with a local headless Chromium and joins them with
// ffmpeg. CHROMIUM and FFMPEG name the two programs. Needs Node 24. A copy of
// the script behind the film of the file package, with 30 frames a second and a poster.
import { spawn } from "node:child_process";
import { copyFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const FPS = 30, TABS = 3;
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

async function tab({ send }, page) {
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
    const ready = await Promise.race([value(`document.readyState === "complete" && typeof draw === "function"`).catch(() => false), pause(500, false)]);
    if (ready) break;
    await pause(50);
  }
  return { value, send: (method, params) => send(method, params, sessionId) };
}

function ffmpeg(...args) {
  return new Promise((done, fail) => spawn(process.env.FFMPEG ?? "ffmpeg", ["-y", "-loglevel", "error", ...args], { stdio: "inherit" })
    .once("error", fail).once("exit", (code) => (code ? fail(new Error(`ffmpeg: exit ${code}`)) : done())));
}

// page: the address of the page. Its draw(t) shows second t, and LENGTH is the last one.
// prepare(tab, still): called once for each tab. picture(tab, t): a PNG in base64.
// name: where the files go, without the ending. poster: the second of the still picture. width, scaler, colors, quality: how they are made.
// sound: the address of the narration, if there is one. It is copied into the video.
export async function render({ page, prepare, picture, name, poster, width, scaler, colors, quality, sound }) {
  const [mode, ...times] = process.argv.slice(2);
  const folder = await mkdtemp(join(tmpdir(), "pqplay-frames-"));
  const program = await browser(join(folder, "profile"));
  const open = async () => { const t = await tab(program, page); await prepare(t, mode === "still"); return t; };
  const save = async (t, second, path) => writeFile(path, Buffer.from(await picture(t, second), "base64"));
  try {
    if (mode === "still") {
      const one = await open();
      for (const t of times) await save(one, Number(t), `still-${t}.png`);
      return;
    }
    const tabs = await Promise.all(Array.from({ length: TABS }, open));
    const count = Math.round((await tabs[0].value("LENGTH")) * FPS);
    let next = 0;
    await Promise.all(tabs.map(async (t) => {
      for (let n; (n = next++) < count; ) await save(t, n / FPS, join(folder, `${String(n).padStart(5, "0")}.png`));
    }));
    const frames = ["-framerate", String(FPS), "-i", join(folder, "%05d.png")];
    const bare = ["-map_metadata", "-1", "-fflags", "+bitexact", "-flags:v", "+bitexact"], out = fileURLToPath(name);
    await copyFile(join(folder, `${String(Math.round(poster * FPS)).padStart(5, "0")}.png`), `${out}.png`);
    await Promise.all([
      ffmpeg(...frames, ...(sound ? ["-i", fileURLToPath(sound), "-map", "0:v", "-map", "1:a", "-c:a", "copy"] : []), "-c:v", "libx264", "-preset", "slow", "-crf", String(quality), "-pix_fmt", "yuv420p", "-movflags", "+faststart", ...bare, `${out}.mp4`),
      // Few flat inks, so a small palette without dithering stays sharp.
      ffmpeg(...frames, "-vf", `fps=12.5,scale=${width}:-1:flags=${scaler},split[a][b];[a]palettegen=max_colors=${colors}:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle`, ...bare, `${out}.gif`),
    ]);
  } finally {
    program.close();
    await pause(300);
    await rm(folder, { recursive: true, force: true, maxRetries: 5 });
  }
}
