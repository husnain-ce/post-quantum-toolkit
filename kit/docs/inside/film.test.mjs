// SPDX-License-Identifier: Apache-2.0 OR MIT
// Plays film.js on a canvas that only writes down the words, then compares the words,
// the narration and the captions with the recorded run and with SPEC.md.
//
//   node --test docs/inside/film.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createContext, runInContext } from "node:vm";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8");
const run = JSON.parse(read("../film/run.json")), timeline = JSON.parse(read("timeline.json")), lines = JSON.parse(read("lines.json"));
const spec = read("../../SPEC.md"), size = Object.fromEntries(run.parts.map(([name, , long]) => [name, long]));
const comma = (n) => String(n).replace(/(\d)(?=(\d{3})+$)/g, "$1,");

function play(given) {
  let words, m = [1, 0, 0, 1, 0, 0], alpha = 1;
  const kept = [], own = {
    font: "", canvas: {}, textAlign: "left",
    get globalAlpha() { return alpha; }, set globalAlpha(x) { alpha = x; },
    setTransform: (...n) => { m = n; }, save: () => kept.push([m, alpha]), restore: () => { [m, alpha] = kept.pop(); },
    translate: (x, y) => { m = [m[0], 0, 0, m[3], m[4] + x, m[5] + y]; },
    measureText: (s) => ({ width: s.length * Number(own.font.match(/([\d.]+)px/)[1]) * 0.55 }),
    fillText: (s, x, y) => {
      const px = Number(own.font.match(/([\d.]+)px/)[1]), long = s.length * px * (own.font.includes("Menlo") ? 0.602 : 0.56);
      const left = m[4] + x - { left: 0, center: long / 2, right: long }[own.textAlign];
      words.push({ s, px, left, right: left + long, y: m[5] + y, alpha });
    },
  };
  const c = new Proxy(own, { get: (o, k) => (k in o ? o[k] : () => ({})), set: (o, k, v) => { o[k] = v; return true; } });
  const page = { getContext: () => c }, world = createContext({ atob, document: { getElementById: () => page } });
  runInContext(`${read("film.js")}; globalThis.film = { load, draw };`, world);
  world.film.load(given);
  return Array.from({ length: timeline.seconds * 5 }, (_, n) => { words = []; world.film.draw(n / 5); return { t: n / 5, words }; });
}
const frames = play({ run, timeline });
// Single bytes on the tape are texture. Everything else is there to be read.
const readable = ({ words }) => words.filter((w) => !/^[0-9a-f]{2}$/.test(w.s) && w.alpha > 0.3);
const texts = new Set(frames.flatMap((f) => readable(f).map((w) => w.s)));

test("the narration, the captions and the script say the same", () => {
  assert.deepEqual(timeline.lines.map((x) => x.text), lines.map((x) => x.text));
  const cues = read("captions.vtt").split("\n\n").slice(1).map((x) => x.trim().split("\n").slice(1).join(" "));
  assert.deepEqual(cues, lines.map((x) => x.text));
  timeline.lines.forEach((x, i) => { assert.ok(x.to > x.from); if (i) assert.ok(x.from > timeline.lines[i - 1].to); });
  assert.ok(timeline.seconds > timeline.lines.at(-1).to + 1);
});

test("sizes that are spoken are the sizes of the recorded file and of the specification", () => {
  const all = lines.map((x) => x.text).join(" "), file = Buffer.from(run.file, "base64");
  assert.ok(all.includes(`${comma(file.length)} bytes`));
  assert.equal(run.parts.reduce((n, [, , long]) => n + long, 0), file.length);
  assert.equal(size.wrapped, 48);
  assert.match(spec, /random 32-byte file key/); assert.match(spec, /pieces of 65536 bytes/); assert.match(spec, /AES-256-GCM/);
  assert.ok(all.includes("random key of 32 bytes") && all.includes("records of 64 kilobytes") && all.includes("256 bits"));
});

test("numbers on screen come from the run", () => {
  const header = run.parts.find(([name]) => name === "check")[1], signed = run.parts.find(([name]) => name === "sign-lattice")[1];
  for (const s of [`${comma(header)} bytes, readable by anybody`, `the first ${comma(signed)} bytes`, `${comma(size.lattice)} bytes in the file`, `${size.curve} bytes in the file`, `${comma(size["sign-lattice"])} bytes`, `${size["sign-curve"]} bytes`, "archive"]) assert.ok(texts.has(s), s);
  assert.ok(texts.has(run.note.trim()));
});

test("the reader's order and errors are those of section 7", () => {
  const seven = spec.slice(spec.indexOf("## 7. Reading a file"), spec.indexOf("## 8."));
  const marks = ["Reject input longer", "Read the structure", "Check the policy", "Check the signature", "Find the entry", "Open every record"].map((x) => seven.indexOf(x));
  assert.ok(marks.every((x, i) => x > 0 && (!i || x > marks[i - 1])), String(marks));
  for (const name of ["too-large", "bad-file", "not-allowed", "no-key", "failed"]) assert.ok(texts.has(name) && seven.includes(`(${name})`), name);
});

test("a tick stands only for a file that was opened", () => {
  assert.equal(Object.keys(run.opened).length, 9); assert.ok(Object.values(run.opened).every(Boolean));
  const less = structuredClone(run); less.opened["go-python"] = false;
  assert.ok(play({ run: less, timeline }).length); // still plays, and draws one tick less
  assert.match(read("film.js"), /if \(opened\[`\$\{keys\[i\]\}-\$\{keys\[j\]\}`\]\)/);
});

test("words can be read: large enough, inside the picture, and still for long enough", () => {
  const since = new Map(), longest = new Map();
  for (const f of frames) for (const w of readable(f)) {
    if (w.left < 0 || w.right > 1920) continue; // on its way in or out
    assert.ok(w.px >= 26, `${w.s} is ${w.px} px`); assert.ok(w.y > 30 && w.y < 1080, `${w.s} at ${w.y}`);
    const key = `${w.s}@${Math.round(w.left)}`; if (!since.has(key)) since.set(key, f.t); longest.set(w.s, Math.max(longest.get(w.s) ?? 0, f.t - since.get(key)));
  }
  // Four words a second, and at least one second.
  const short = [...texts].map((s) => [s, longest.get(s) ?? 0, Math.max(1, s.split(" ").length / 4)]).filter(([, is, needs]) => is + 0.05 < needs);
  assert.deepEqual(short, []);
});

test("nothing claims more than a draft", () => {
  const said = [...texts, ...lines.map((x) => x.text)].join(" ");
  assert.match(said, /only its authors have reviewed it/);
  assert.doesNotMatch(said, /unbreakable|audited|unique|the first (post|hybrid)|quantum.safe|guarantee/i);
});
