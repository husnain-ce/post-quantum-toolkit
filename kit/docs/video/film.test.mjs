// SPDX-License-Identifier: AGPL-3.0-only
// Plays film.js on a canvas that draws nothing and writes down every word, where it
// stands and when. Then compares the words with run.json.
//
//   node --test docs/video/film.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createContext, runInContext } from "node:vm";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8");
const RUN = JSON.parse(read("run.json"));
const FPS = 10;

// A canvas context that knows where it is and forgets everything else.
function recorder(words) {
  let m = [1, 0, 0, 1, 0, 0];
  const kept = [];
  const times = (n) => { const [a, b, c, d, e, f] = m; m = [a * n[0] + c * n[1], b * n[0] + d * n[1], a * n[2] + c * n[3], b * n[2] + d * n[3], a * n[4] + c * n[5] + e, b * n[4] + d * n[5] + f]; };
  const own = {
    font: "", canvas: {},
    setTransform: (...n) => { m = n; }, save: () => kept.push(m), restore: () => { m = kept.pop(); },
    translate: (x, y) => times([1, 0, 0, 1, x, y]), scale: (x, y) => times([x, 0, 0, y, 0, 0]),
    rotate: (a) => times([Math.cos(a), Math.sin(a), -Math.sin(a), Math.cos(a), 0, 0]),
    fillText: (text, x, y) => {
      const size = Number(own.font.match(/([\d.]+)px/)[1]), scale = Math.hypot(m[0], m[1]);
      const px = m[0] * x + m[2] * y + m[4], py = m[1] * x + m[3] * y + m[5];
      words.push({ text, x: px, y: py, size: size * scale, end: px + text.length * size * scale * 0.56 });
    },
  };
  return new Proxy(own, { get: (o, name) => (name in o ? o[name] : () => ({})), set: (o, name, value) => { o[name] = value; return true; } });
}

function play(run) {
  const words = [];
  const context = recorder(words), page = { width: 0, height: 0, getContext: () => context };
  const world = createContext({ document: { getElementById: () => page, createElement: () => page } });
  runInContext(`${read("film.js")}; globalThis.film = { load, draw, LENGTH };`, world);
  world.film.load(structuredClone(run));
  return Array.from({ length: world.film.LENGTH * FPS }, (_, n) => {
    words.length = 0;
    world.film.draw(n / FPS);
    // What a viewer can see: inside the picture.
    return words.filter((w) => w.x > 0 && w.x < 1920 && w.y > 0 && w.y < 1080).map((w) => ({ ...w }));
  });
}
const frames = play(RUN);
const texts = (all) => [...new Set(all.flat().map((w) => w.text))];
const shown = texts(frames);

const steps = { "Sealed": RUN.sealed, "Python.": RUN.opened.python, "TypeScript.": RUN.opened.typescript };
const start = (command) => command.split(" --")[0];
const message = RUN.changed.refused.go.said;

test("every number on screen is in the run", () => {
  const allowed = new Set([
    ...RUN.text.trimEnd().split("\n"), RUN.names.old, RUN.names.new,
    `byte of ${String(RUN.sealed.bytes).replace(/(\d)(\d{3})$/, "$1,$2")}`,
    "Free software, AGPL 3.0",
  ]);
  const numbers = shown.filter((text) => /\d/.test(text));
  assert.deepEqual(numbers.filter((text) => !allowed.has(text)), []);
  assert.deepEqual([...allowed].filter((text) => /\d/.test(text) && !numbers.includes(text)), []);
});

test("no result is typed into the film", () => {
  // Another run must give another picture. Each fact is changed on its own.
  const other = [
    ["sealed.bytes", 9123, "byte of 9,123"], ["names.old", "OLD-1", "OLD-1"], ["names.new", "NEW-2", "NEW-2"],
    ["opened.python.text", "From Python 77\n", "From Python 77"], ["opened.typescript.text", "From Node 88\n", "From Node 88"],
    ["sealed.command", "seal-it --x", "seal-it"], ["opened.python.command", "open-it --x", "open-it"],
    ["changed.refused.go.said", "Refused 55.", "Refused 55."],
  ];
  for (const [path, value, expected] of other) {
    const run = structuredClone(RUN), keys = path.split("."), last = keys.pop();
    keys.reduce((o, k) => o[k], run)[last] = value;
    assert.ok(texts(play(run)).includes(expected), path);
  }
});

test("commands and the message stand where they belong", () => {
  for (const [word, step] of Object.entries(steps)) {
    assert.equal(step.exit, 0);
    const together = frames.filter((f) => f.some((w) => w.text === word) && f.some((w) => w.text === start(step.command)));
    assert.ok(together.length > FPS, `${word} with ${start(step.command)}`);
  }
  for (const part of message.split(/(?<=\.) /)) assert.ok(shown.includes(part), part);
});

test("the run says what the film claims", () => {
  assert.match(RUN.sealed.command, /--sign /);
  for (const step of Object.values(RUN.opened)) { assert.equal(step.exit, 0); assert.equal(step.text, RUN.text); }
  assert.equal(RUN.changed.bytes, 1);
  // "and nothing comes out", in all three languages
  for (const step of Object.values(RUN.changed.refused)) { assert.equal(step.exit, 1); assert.equal(step.wrote_a_file, false); }
});

test("plain words, and the honest ones", () => {
  const said = shown.join(" ");
  const free = shown.filter((text) => !/^(hfc|python|hybrid-file-crypto|ML-KEM)/.test(text)).join(" ");
  assert.match(said, /A draft, reviewed by its authors only\./);
  assert.doesNotMatch(free, /[;\u2013\u2014]| - /);
  assert.doesNotMatch(said, /\b(new|unique|first|unbreakable|military|audited|production|FIPS|patented)\b/i);
});

test("one second of rest for every four words", () => {
  // The words that rest in the same second are one shot. Names and rows on the
  // parcel repeat, so only the words on the table and the end label count.
  const skip = new Set([RUN.names.old, RUN.names.new, ...RUN.text.trimEnd().split("\n")]);
  const still = frames.map((f, n) => new Set(f.filter((w) => !skip.has(w.text) && n > 0 && w.end < 1935
    && frames[n - 1].some((p) => p.text === w.text && Math.hypot(p.x - w.x, p.y - w.y) < 1.5)).map((w) => w.text)));
  const shots = [];
  still.forEach((set) => {
    const last = shots.at(-1);
    if (!set.size) { if (last?.words.size) shots.push({ words: new Set(), rest: 0 }); return; }
    if (!last) shots.push({ words: new Set(set), rest: 1 });
    else { last.rest++; set.forEach((w) => last.words.add(w)); }
  });
  const real = shots.filter((s) => s.words.size);
  assert.equal(real.length, 10);
  for (const { words, rest } of real) {
    const count = [...words].join(" ").split(/\s+/).length;
    assert.ok(rest / FPS >= count / 4, `${[...words].join(" ")}: ${count} words in ${rest / FPS} s`);
  }
});

test("large type", () => {
  // At 480 pixels wide a quarter of this size is left.
  for (const w of frames.flat()) assert.ok(w.size >= 40 || w.size === 0 || /^(ML-KEM|X25519)/.test(w.text), `${w.text}: ${w.size}`);
});

test("the voice says what the script and the captions say, and its number is the size of the file", () => {
  const lines = JSON.parse(read("lines.json")), { lines: spoken } = JSON.parse(read("timeline.json"));
  const cues = read("captions.vtt").split("\n\n").slice(1).map((x) => x.trim().split("\n").slice(1).join(" "));
  assert.deepEqual(spoken.map((x) => x.text), lines.map((x) => x.text));
  assert.deepEqual(cues, lines.map((x) => x.text));
  spoken.forEach((x, i) => assert.ok(x.to > x.from && (!i || x.from >= spoken[i - 1].to) && x.to < 55, x.text));
  const bytes = String(RUN.sealed.bytes).replace(/(\d)(?=(\d{3})+$)/g, "$1,");
  assert.ok(lines.some((x) => x.text.includes(`one byte out of ${bytes}`)), bytes);
});
