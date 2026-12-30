// SPDX-License-Identifier: Apache-2.0 OR MIT
// The film as a function of time: draw(t) paints the frame at t seconds and keeps
// no state between calls. A server is a door with a letter slot. What a scanner
// asks goes in on paper. Every number and result on that paper comes from run.json.

const W = 1920, H = 1080, LENGTH = 40;
const WALL = "#f4bd2a", DOOR = "#e3a312", SHADE = "#c98a06", INK = "#17213a", PAPER = "#fffdf7", SOFT = "#5a6676", RED = "#cf2e21";
const SANS = '"Avenir Next", Avenir, "Segoe UI", "Helvetica Neue", Arial, sans-serif';
const MONO = 'Menlo, Consolas, "DejaVu Sans Mono", monospace';

let c, run, film;

// ---- small tools ----

const clamp = (x) => Math.max(0, Math.min(1, x));
const span = (t, a, b) => clamp((t - a) / (b - a));
const ease = (x) => (x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2);
const move = (t, a, b, from = 0, to = 1) => from + (to - from) * ease(span(t, a, b));

function text(words, x, y, { size = 40, color = INK, font = SANS, weight = 500, align = "left" } = {}) {
  c.fillStyle = color; c.textAlign = align; c.textBaseline = "alphabetic";
  c.font = `${weight} ${size}px ${font}`;
  c.fillText(words, x, y);
}
function box(x, y, w, h, color) { c.fillStyle = color; c.fillRect(x, y, w, h); }
function within(x, y, w, h, paint) { c.save(); c.beginPath(); c.rect(x, y, w, h); c.clip(); paint(); c.restore(); }
function sheet(x, y, w, h) { box(x + 14, y + 14, w, h, SHADE); box(x, y, w, h, PAPER); }

// Words come up line by line from behind an edge, like paper from a slot, and leave the same way.
function words(t, a, b, lines, { x = 110, y = 300, size = 112, lead = 1.08, color = INK, weight = 800, font = SANS } = {}) {
  if (t < a || t > b) return;
  lines.forEach((line, i) => {
    const from = a + i * 0.07, k = move(t, from, from + 0.5, 1, 0) - move(t, b - 0.4, b);
    const base = y + i * size * lead;
    if (Math.abs(k) >= 1) return;
    within(0, base - size * 0.86, W, size * 1.12, () => text(line, x, base + k * size * 1.15, { size, color, weight, font }));
  });
}
const small = (t, a, b, lines, y, more = {}) => words(t, a, b, lines, { y, size: 44, lead: 1.3, weight: 600, ...more });

// ---- the door ----

const ONE = { x: 930, w: 900, top: 84, slot: 268 }, LEFT = { x: 110, w: 800, top: 366, slot: 536 }, RIGHT = { ...LEFT, x: 1010 };
const between = (a, b, k) => Object.fromEntries(Object.keys(a).map((n) => [n, a[n] + (b[n] - a[n]) * k]));
const LINE = 48, PX = 960, PW = 840; // the paper that fits the slot

function door({ x, w, top, slot }, name, open = 0) {
  const left = x - 0.001;
  box(left - 16, top - 16, w + 32, H, INK);             // the frame, and the dark behind the door
  within(left, top, w, H, () => {
    const dx = open * (w + 40);
    box(left + dx, top, w, H, DOOR);
    c.strokeStyle = SHADE; c.lineWidth = 6;
    c.strokeRect(left + dx + 46, slot + 110, w - 92, H);
    box(left + dx + w / 2 - 190, top + 26, 380, 62, INK);
    text(name, left + dx + w / 2, top + 67, { size: 34, font: MONO, weight: 700, color: WALL, align: "center" });
    box(left + dx + 14, slot - 30, w - 28, 60, SHADE);
    box(left + dx + 22, slot - 16, w - 44, 32, INK);
  });
}
// Paint something that is partly inside the slot: only the part below the edge shows.
const hanging = (slot, paint) => within(0, slot, W, H - slot, paint);

function strip(name, x, y, w, h = LINE, size = 27) {
  box(x, y, w, h, RED);
  text(name, x + 24, y + h * 0.69, { size, font: MONO, weight: 700, color: PAPER });
}

// The offer, one cipher suite to a line. gap: how much of the old line's place is still open.
function offer(top, red, gap) {
  const rows = film.suites, n = rows.length;
  hanging(ONE.slot, () => {
    const cut = film.oldAt;
    const place = (i) => top + 20 + (i - (i > cut ? 1 - gap : 0)) * LINE;
    const bottom = place(n) + 20;
    if (bottom < ONE.slot) return;
    const y = Math.max(top, 0), end = Math.min(bottom, H + 40);
    if (end > y) sheet(PX, y, PW, end - y);
    if (gap < 1 && gap > 0) box(PX - 1, place(cut), PW + 16, LINE * gap, DOOR);
    for (let i = 0; i < n; i++) {
      const at = place(i);
      if (at < ONE.slot - LINE || at > H) continue;
      if (i !== cut) text(rows[i], PX + 24, at + 33, { size: 27, font: MONO });
      else if (gap === 1) {
        text(rows[i], PX + 24, at + 33, { size: 27, font: MONO });
        if (red > 0) within(PX, at, PW * red, LINE, () => strip(rows[i], PX, at, PW));
      }
    }
  });
}

// One line of the report, as a note of its own.
function note(y, what, said) {
  sheet(PX, y, PW, 210);
  text("In the report:", PX + 40, y + 66, { size: 36, weight: 600, color: SOFT });
  text(what, PX + 40, y + 154, { size: 62, font: MONO, weight: 700 });
  text(said, PX + PW - 40, y + 154, { size: 62, font: MONO, weight: 700, align: "right", color: RED });
}

// ---- shots ----

const HOLD = 600 - 21 * LINE; // the top of the list when the old line is in the middle

function report(t) {
  const y = move(t, 3.4, 4.3, 120, H + 40);
  if (y > H) return;
  sheet(PX - 60, y, PW + 60, 830);
  text(film.scanner, PX, y + 92, { size: 34, font: MONO, color: SOFT });
  film.lines.forEach(([what, said], i) => {
    const at = y + 190 + i * 104, wrong = i === film.wrongAt;
    const row = (color) => { text(what, PX, at + 24, { size: 42, font: MONO, weight: 700, color }); text(said, PX + 250, at + 24, { size: 42, font: MONO, weight: wrong ? 700 : 400, color }); };
    row(INK);
    if (wrong) within(PX - 60, at - 42, (PW + 60) * move(t, 0.3, 0.9), 96, () => { box(PX - 60, at - 42, PW + 60, 96, RED); row(PAPER); });
  });
}

function result(t) {
  // 585 answers of the whole recording on one sheet, first seen from very near.
  if (t < 21.1 || t > 29.3) return;
  const cols = 9, rows = Math.ceil(film.answers.length / cols), w = 1090, h = 900, x = 760, y = 56;
  const cw = (w - 30) / cols, rh = (h - 30) / rows;
  const spot = (i) => [x + 15 + Math.floor(i / rows) * cw, y + 15 + (i % rows) * rh];
  const [fx, fy] = spot(film.firstWrong);
  const near = move(t, 21.6, 23, 1, 0), zoom = Math.pow(11, near);
  const cx = fx + near * 40, cy = fy + rh / 2;
  const lift = move(t, 21.1, 21.8, H, 0) + move(t, 28.4, 29.2, 0, H);
  c.save();
  // The wrong line starts in the middle and the page shrinks back around it to its place.
  const at = [cx + (1000 - cx) * near, cy + (560 - cy) * near];
  c.translate(at[0], at[1] + lift); c.scale(zoom, zoom); c.translate(-cx, -cy);
  box(x + 14 / zoom, y + 14 / zoom, w, h, SHADE); box(x, y, w, h, PAPER);
  const cell = (question, answer, ax, ay, bad) => {
    if (bad) box(ax - 2, ay, cw, rh, RED);
    text(question, ax + 2, ay + rh * 0.72, { size: 6.3, font: MONO, weight: bad ? 700 : 400, color: bad ? PAPER : INK });
    text(answer, ax + cw - 6, ay + rh * 0.72, { size: 6.9, font: MONO, weight: 700, align: "right", color: bad ? PAPER : INK });
  };
  const wrong = [];
  film.answers.forEach(([, question, answer, verdict], i) => {
    if (verdict === "right") cell(question, answer, ...spot(i), false); else wrong.push(i);
  });
  // The wrong ones shrink less and stick out of the page, so that they can be found from far away.
  const big = 1 + 2.2 * (1 - near);
  wrong.forEach((i, n) => {
    const [ax, ay] = spot(i);
    c.save(); c.translate(ax + cw + 20 * (1 - near), ay + n * rh * (big - 1) * 1.08); c.scale(big, big);
    cell(film.answers[i][1], film.answers[i][2], -cw, 0, true);
    c.restore();
  });
  c.restore();
}

function draw(t) {
  box(0, 0, W, H, WALL);
  const two = move(t, 28.6, 29.5) - move(t, 37.2, 38), open = move(t, 32.2, 32.9) - move(t, 33.9, 34.6);
  const doors = [between(ONE, LEFT, two), { ...RIGHT, x: RIGHT.x + 1000 * (1 - two) }];
  doors.forEach((d, i) => {
    if (i && !two) return;
    const twin = film.twins[i];
    door(d, twin.name, open);
    if (open > 0) within(d.x, d.top, (d.w + 40) * open, H, () => text(twin.behind ? "yes" : "no", d.x + 60, 760, { size: 260, weight: 800, color: WALL }));
    if (t > 29.1 && t < 31.3) hanging(d.slot, () => strip(film.old, d.x + 40, move(t, 29.3, 30.6, H + 10, d.slot - 90), d.w - 80, 76, 34));
  });

  // The first question goes in.
  if (t > 3.9 && t < 10.1) {
    const top = t < 7.7 ? move(t, 4, 5.7, H + 20, HOLD) : move(t, 7.7, 9.7, HOLD, ONE.slot - (film.suites.length + 1) * LINE);
    offer(top, move(t, 5.6, 6.1), 1);
  }
  if (t > 11.3 && t < 14.1) note(move(t, 11.3, 12, H + 20, 700), ...film.lines[film.wrongAt]);

  // The same question goes in without the old line.
  if (t > 15.9 && t < 20.3) {
    const top = t < 18.5 ? move(t, 16, 17.3, H + 20, HOLD) : move(t, 18.5, 19.9, HOLD, ONE.slot - (film.suites.length + 1) * LINE);
    offer(top, 1, t < 17.6 ? 1 : move(t, 17.9, 18.4, 0.999, 0));
    if (t >= 17.6 && t < 18.9) {
      const k = move(t, 17.6, 18.8);
      c.save(); c.translate(PX - k * 260, HOLD + 20 + film.oldAt * LINE + k * k * 700); c.rotate(-k * 0.35);
      strip(film.old, 0, 0, PW); c.restore();
    }
  }
  if (t > 19.8 && t < 22.5) hanging(ONE.slot, () => {
    const y = ONE.slot + move(t, 19.8, 20.5, -340, 0) - 10;
    sheet(PX, y, PW, 330);
    text(film.reply.version, PX + 40, y + 190, { size: 150, weight: 800 });
    text(film.reply.suite, PX + 44, y + 270, { size: 27, font: MONO });
  });

  report(t);
  words(t, -1, 3.8, ["One line of", "this report", "is wrong."]);
  small(t, -1, 3.7, ["The server does", `accept ${film.reply.version}.`], 680);

  words(t, 4.1, 9.4, ["The scanner", "asked for", `${film.reply.version}.`]);
  small(t, 4.9, 9.3, [`Its list has ${film.suites.length} lines.`, "One of them is old."], 680);

  words(t, 9.6, 13, ["No answer."]);
  small(t, 9.9, 12.9, ["The server hung up.", `${film.back} bytes came back.`], 440);

  // The slot opens until its dark fills the picture.
  if (t > 12.6 && t < 16.3) {
    const k = move(t, 12.6, 13.3) - move(t, 15.6, 16.3), s = [ONE.x + 22, ONE.slot - 16, ONE.w - 44, 32];
    if (k > 0) box(s[0] * (1 - k), s[1] * (1 - k), s[2] + (W - s[2]) * k, s[3] + (H - s[3]) * k, INK);
    words(t, 13.1, 15.9, ["Silence", "is not a no."], { size: 260, y: 520, color: WALL, lead: 1.04 });
  }

  words(t, 16.2, 19.7, ["Ask again", "without", "that line."]);
  words(t, 19.8, 21.6, ["Now it", "answers."]);

  result(t);
  words(t, 22.5, 28.7, [String(film.counts.right)], { size: 270, y: 330 });
  words(t, 22.55, 28.7, ["right answers"], { y: 450, size: 84 });
  words(t, 22.65, 28.7, [`${film.counts.wrong} wrong`], { y: 620, color: RED });
  small(t, 22.7, 28.6, ["We built the servers,", "so we can count."], 740);
  small(t, 22.75, 28.6, [`${run.scan.tool}, one recorded run.`, `${film.counts.silent} unanswered, ${film.counts.failed} failed.`], 920, { size: 34 });

  const across = { y: 190 };
  words(t, 28.9, 34.2, ["Do they accept the old line?"], across);
  small(t, 30.5, 32.2, ["Both stay silent."], 290, { size: 52 });
  small(t, 32.0, 34.2, ["Behind the doors they differ."], 290, { size: 52 });
  words(t, 34.2, 37.4, ["Nobody outside can tell."], across);
  if (t > 34.3 && t < 37.9) {
    const y = move(t, 34.3, 35, H + 20, 660) + move(t, 37, 37.7, 0, H - 640);
    sheet(210, y, 1500, 230);
    text("The right answer is", 270, y + 143, { size: 62, weight: 600 });
    text(film.unknown, 1650, y + 150, { size: 130, weight: 800, align: "right" });
  }

  words(t, 37.6, 99, ["pqplay"], { size: 200, y: 360 });
  small(t, 37.7, 99, ["Local servers", "with known answers."], 520, { size: 60, lead: 1.2 });
  if (t > 37.7) hanging(ONE.slot, () => {
    const y = ONE.slot + move(t, 37.7, 38.4, -410, 0) - 10;
    sheet(PX, y, PW, 400);
    text(film.command, PX + 40, y + 104, { size: 38, font: MONO, weight: 700 });
    film.facts.forEach(([question, answer], i) => {
      text(question, PX + 40, y + 220 + i * 90, { size: 44, font: MONO });
      text(answer, PX + PW - 40, y + 220 + i * 90, { size: 44, font: MONO, weight: 700, align: "right" });
    });
  });
}

function load(data, scale) {
  run = data;
  const names = run.offer.suites.map(([, name]) => name);
  const first = run.replies[run.scan.server];
  const versions = { "0301": "TLS 1", "0302": "TLS 1.1", "0303": "TLS 1.2" };
  film = {
    scanner: `${run.scan.tool} ${run.scan.version}`,
    lines: run.scan.lines,
    wrongAt: run.scan.lines.findIndex(([what]) => what === versions[first.shorter.version]),
    suites: names,
    oldAt: run.offer.suites.findIndex(([id]) => id === run.offer.old),
    back: first.whole.bytes,
    reply: { version: versions[first.shorter.version], suite: names[run.offer.suites.findIndex(([id]) => id === first.shorter.suite)] },
    answers: run.score.answers,
    firstWrong: run.score.answers.findIndex((a) => a[3] === "wrong"),
    counts: run.score.counts,
    twins: Object.keys(run.behind).map((name) => ({ name, behind: run.behind[name] })),
    unknown: run.facts[run.scan.server]["kex.static-rsa"],
    facts: Object.entries(run.facts[run.scan.server]).reverse(),
    command: `./pqplay show ${run.scan.server}`,
  };
  film.old = names[film.oldAt];
  const canvas = document.getElementById("stage");
  canvas.width = W * scale; canvas.height = H * scale;
  c = canvas.getContext("2d");
  c.scale(scale, scale);
}
