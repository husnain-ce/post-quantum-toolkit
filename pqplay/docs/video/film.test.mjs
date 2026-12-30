// SPDX-License-Identifier: Apache-2.0 OR MIT
// Runs the film without a browser, writes down every word it paints, and compares
// the words with the captured run and with the recording. Needs Node 24.
//
//   node --test docs/video/film.test.mjs     from the folder that holds go.mod
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const here = (name) => new URL(name, import.meta.url);
const run = JSON.parse(readFileSync(here("run.json"), "utf8"));
const source = readFileSync(here("film.js"), "utf8");
const FPS = 30;

// A canvas that paints nothing. For each frame it keeps the words, where they
// are, and whether a clip leaves room for them.
function watch(data, rate = FPS) {
  let now, m = [1, 0, 0, 1, 0, 0], clip = [0, 0, 1920, 1080], path = clip;
  const kept = [], frames = [];
  const at = (x, y) => [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
  const c = {
    font: "", fillStyle: "", textAlign: "left",
    save() { kept.push([m, clip]); }, restore() { [m, clip] = kept.pop(); },
    translate(x, y) { m = [...m.slice(0, 4), ...at(x, y)]; },
    scale(x, y) { m = [m[0] * x, m[1] * x, m[2] * y, m[3] * y, m[4], m[5]]; },
    rotate(a) { const [p, q, r, s, e, f] = m, k = Math.cos(a), l = Math.sin(a); m = [p * k + r * l, q * k + s * l, r * k - p * l, s * k - q * l, e, f]; },
    beginPath() {}, strokeRect() {}, fillRect() {},
    rect(x, y, w, h) { path = [...at(x, y), ...at(x + w, y + h)]; },
    clip() { clip = [Math.max(clip[0], path[0]), Math.max(clip[1], path[1]), Math.min(clip[2], path[2]), Math.min(clip[3], path[3])]; },
    fillText(words, x, y) {
      const [, weight, size, font] = this.font.match(/^(\d+) ([\d.]+)px (.*)$/), [px, py] = at(x, y), tall = size * Math.hypot(m[0], m[1]);
      const seen = py - tall * 0.6 >= clip[1] - 1 && py <= clip[3] + 1 && px < clip[2] && clip[2] > clip[0];
      now.push({ words, x: px, y: py, size: tall, weight, mono: font.includes("Menlo"), seen });
    },
  };
  const film = {};
  runInNewContext(`${source}\nout.load = load; out.draw = draw; out.LENGTH = LENGTH;`, { out: film, document: { getElementById: () => ({ getContext: () => c }) } });
  film.load(data, 1);
  for (let n = 0; n < film.LENGTH * rate; n++) { now = []; film.draw(n / rate); frames.push(now.filter((w) => w.seen)); }
  assert.equal(kept.length, 0);
  return { frames, length: film.LENGTH };
}
const { frames, length } = watch(run);
const said = new Set(frames.flat().map((w) => w.words));
const titles = new Set(frames.flat().filter((w) => !w.mono).map((w) => w.words));

// An independent reading of the offer, straight from its bytes.
function offered(hex) {
  const b = Buffer.from(hex, "hex"), at = 44 + b[43], size = b.readUInt16BE(at);
  assert.equal(b.readUInt16BE(3), b.length - 5);
  assert.equal(b.readUIntBE(6, 3), b.length - 9);
  return Array.from({ length: size / 2 }, (_, i) => b.subarray(at + 2 + 2 * i, at + 4 + 2 * i).toString("hex"));
}
const suites = offered(run.offer.record), shorter = offered(run.offer.shorter);

// An independent count, from the recording and not from run.json.
const recording = JSON.parse(readFileSync(here(`../../${run.score.file}`), "utf8"));

test("the offer on screen is the offer that was sent", () => {
  assert.deepEqual(run.offer.suites.map(([id]) => id), suites);
  assert.deepEqual(shorter, suites.filter((id) => id !== run.offer.old), "only the old line is taken out");
  assert.equal(shorter.length, suites.length - 1);
  assert.ok(titles.has(`Its list has ${suites.length} lines.`));
  for (const [id, name] of run.offer.suites) assert.ok(said.has(name), `${id} ${name} never appears`);
});

test("silence with the old line, an answer without it", () => {
  for (const [name, r] of Object.entries(run.replies)) {
    assert.deepEqual(r.whole, { answer: "none", bytes: 0 }, name);
    assert.equal(r.shorter.answer, "hello", name);
    assert.equal(r.shorter.version, "0303", name);
  }
  assert.equal(run.scan.bytes_back, 0);
  assert.ok(titles.has("0 bytes came back."));
  assert.ok(titles.has("TLS 1.2") && titles.has("accept TLS 1.2."));
  assert.deepEqual(run.scan.lines.find(([what]) => what === "TLS 1.2"), ["TLS 1.2", "not offered"]);
});

test("the score is the score of the recording", () => {
  const answered = recording.runs.filter((r) => !r.error);
  const given = new Map(answered.map((r) => [r.scenario, r.answers]));
  for (const [scenario, question, answer] of run.score.answers) assert.equal(given.get(scenario)[question], answer, `${scenario} ${question}`);
  const count = (v) => run.score.answers.filter((a) => a[3] === v).length;
  assert.equal(new Set(run.score.answers.map((a) => a.slice(0, 2).join())).size, run.score.answers.length);
  assert.equal(run.score.counts.overclaim + run.score.counts.abstained, 0, "the film shows right and wrong only");
  for (const v of ["right", "wrong"]) assert.equal(count(v), run.score.counts[v]);
  // The page of scores was written from the same recording.
  const row = readFileSync(here("../scores.md"), "utf8").match(/\| \[testssl\.sh ([\d.]+)\].*/);
  const cells = row[0].split("|").slice(2, 8).map(Number), k = run.score.counts;
  assert.deepEqual(cells, [k.right, k.wrong, k.overclaim, k.abstained, k.silent, k.failed]);
  assert.equal(row[1], run.scan.version);
  assert.ok(titles.has(String(cells[0])) && titles.has(`${cells[1]} wrong`) && titles.has(`${cells[4]} unanswered, ${cells[5]} failed.`));
  const sheet = frames[Math.round(28 * FPS)].filter((w) => w.mono && w.words.match(/^(yes|no|unknown)$/));
  assert.equal(sheet.length, run.score.answers.length, "one row on the sheet for each answer");
});

test("unknown is the stated truth for both doors, and they differ behind", () => {
  for (const f of Object.values(run.facts)) assert.deepEqual(f, { "kex.static-rsa": "unknown", "tls.1.2": "yes" });
  assert.deepEqual(Object.values(run.behind).sort(), [false, true]);
  assert.deepEqual(run.replies[Object.keys(run.behind)[0]], run.replies[Object.keys(run.behind)[1]], "from outside they look the same");
  assert.ok(titles.has("unknown"));
});

test("no number on screen is typed into the film", () => {
  // Change every number in the run. None of the old ones may stay on screen.
  const other = structuredClone(run);
  other.scan.version = "9.9";
  Object.assign(other.score.counts, { right: 7001, wrong: 7002, silent: 7003, failed: 7004 });
  other.offer.suites.push(["ffff", "EXTRA"]);
  for (const r of Object.values(other.replies)) { r.whole.bytes = 7005; r.shorter.version = "0302"; }
  const changed = new Set(watch(other, 4).frames.flat().filter((w) => !w.mono).map((w) => w.words));
  for (const words of titles) if (/\d/.test(words)) assert.ok(!changed.has(words), `"${words}" does not come from run.json`);
  for (const words of ["7001", "7002 wrong", "7003 unanswered, 7004 failed.", "7005 bytes came back.", `Its list has ${suites.length + 1} lines.`, "accept TLS 1.1."]) assert.ok(changed.has(words), words);
});

test("there is time to read", () => {
  // For each piece of prose, the longest time in which it stands still.
  const still = new Map(), open = new Map();
  frames.forEach((frame, n) => {
    for (const w of frame.filter((w) => !w.mono && /\w/.test(w.words))) {
      const key = `${w.words}|${w.x.toFixed(1)}|${w.y.toFixed(1)}`, before = open.get(key);
      const since = before && before.last === n - 1 ? before.since : n;
      open.set(key, { since, last: n });
      const best = still.get(w.words);
      if (!best || n - since > best.to - best.from) still.set(w.words, { from: since, to: n });
    }
  });
  // Words that stand still together are read together, one after another.
  const blocks = [];
  for (const [words, s] of [...still].sort((a, b) => a[1].from - b[1].from)) {
    const last = blocks.at(-1), n = words.split(" ").length;
    if (last && s.from < last.to - FPS / 2) { last.words.push(words); last.count += n; last.to = Math.max(last.to, s.to); } else blocks.push({ ...s, words: [words], count: n });
  }
  for (const b of blocks) {
    const seconds = (b.to - b.from + 1) / FPS;
    if (process.env.SHOW) console.log(seconds.toFixed(1), "s,", b.count, "words:", b.words.join(" / "));
    assert.ok(seconds >= b.count / 4, `${seconds.toFixed(2)} s for ${b.count} words: ${b.words.join(" / ")}`);
  }
  assert.ok(length >= 30 && length <= 40);
  assert.ok(statSync(here("silence-is-not-a-no.mp4")).size <= 8e6 && statSync(here("silence-is-not-a-no.gif")).size <= 5e6);
});

test("plain words", () => {
  for (const words of titles) {
    assert.doesNotMatch(words, /[;\u2013\u2014]| - /, words);
    assert.doesNotMatch(words, /\b(new|unique|first|unbreakable|military|audited|production)\b/i, words);
  }
});

test("the voice says what the script and the captions say, inside the film", () => {
  const read = (name) => readFileSync(here(name), "utf8");
  const text = JSON.parse(read("lines.json")).map((x) => x.text), { lines } = JSON.parse(read("timeline.json"));
  const cues = read("captions.vtt").split("\n\n").slice(1).map((x) => x.trim().split("\n").slice(1).join(" "));
  assert.deepEqual(lines.map((x) => x.text), text);
  assert.deepEqual(cues, text);
  lines.forEach((x, i) => assert.ok(x.to > x.from && (!i || x.from >= lines[i - 1].to) && x.to < length, x.text));
});
