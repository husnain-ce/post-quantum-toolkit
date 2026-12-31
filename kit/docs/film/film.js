// SPDX-License-Identifier: AGPL-3.0-only
// The film as a function of time: draw(t) paints the frame at t seconds and keeps
// no state between calls. Each dot of the sealed file is one byte of run.json.

const W = 1280, H = 720, LENGTH = 52;
const PAPER = "#e2eae3", INK = "#17213a", SOFT = "#5a6676", FAINT = "#b4c1b9";
const LATTICE = "#1f4fd8", CURVE = "#d5382a";
const SANS = '"Avenir Next", Avenir, "Segoe UI", "Helvetica Neue", Arial, sans-serif';
const MONO = 'Menlo, Consolas, "DejaVu Sans Mono", monospace';

let c, run, bytes, part, cells;

// ---- small tools ----

const clamp = (x) => Math.max(0, Math.min(1, x));
const span = (t, a, b) => clamp((t - a) / (b - a));
const ease = (x) => (x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2);
const out = (x) => 1 - Math.pow(1 - x, 4);
const mix = (a, b, x) => a + (b - a) * x;
const show = (t, a, b, fade = 0.35) => Math.min(span(t, a, a + fade), 1 - span(t, b - fade, b));
// The same "random" number for the same index in every frame.
const noise = (i) => { let x = Math.imul(i ^ 0x9e3779b9, 0x85ebca6b); x ^= x >>> 13; x = Math.imul(x, 0xc2b2ae35); return ((x ^ (x >>> 16)) >>> 0) / 2 ** 32; };

function text(words, x, y, { size = 18, color = INK, font = SANS, weight = 500, align = "left", alpha = 1 } = {}) {
  if (alpha <= 0) return;
  c.globalAlpha = alpha; c.fillStyle = color; c.textAlign = align; c.textBaseline = "alphabetic";
  c.font = `${weight} ${size}px ${font}`;
  c.fillText(words, x, y);
  c.globalAlpha = 1;
}
function width(words, size, font = SANS, weight = 500) { c.font = `${weight} ${size}px ${font}`; return c.measureText(words).width; }
function line(points, color, w = 1.5, alpha = 1, dash = []) {
  if (alpha <= 0) return;
  c.globalAlpha = alpha; c.strokeStyle = color; c.lineWidth = w; c.lineJoin = c.lineCap = "round"; c.setLineDash(dash);
  c.beginPath(); points.forEach(([x, y], i) => (i ? c.lineTo(x, y) : c.moveTo(x, y))); c.stroke();
  c.setLineDash([]); c.globalAlpha = 1;
}
const along = (a, b, x) => [mix(a[0], b[0], x), mix(a[1], b[1], x)];
function disc(x, y, r, color, alpha = 1, ring = 0) {
  if (alpha <= 0 || r <= 0) return;
  c.globalAlpha = alpha; c.beginPath(); c.arc(x, y, r, 0, 7);
  if (ring) { c.strokeStyle = color; c.lineWidth = ring; c.stroke(); } else { c.fillStyle = color; c.fill(); }
  c.globalAlpha = 1;
}
function tick(x, y, color, k) {
  if (k <= 0) return;
  const a = [x, y - 6], b = [x + 5, y - 1], d = [x + 15, y - 13];
  line(k < 0.4 ? [a, along(a, b, k / 0.4)] : [a, b, along(b, d, (k - 0.4) / 0.6)], color, 3);
}
function cross(x, y, color, k) {
  if (k <= 0) return;
  line([[x, y - 13], along([x, y - 13], [x + 13, y], clamp(k * 2))], color, 3);
  if (k > 0.5) line([[x + 13, y - 13], along([x + 13, y - 13], [x, y], k * 2 - 1)], color, 3);
}
function caption(t, a, b, head, sub) {
  const k = show(t, a, b, 0.3);
  if (k <= 0) return;
  const rise = 10 * (1 - out(span(t, a, a + 0.5)));
  text(head, 80, 84 + rise, { size: 36, weight: 600, alpha: k });
  if (sub) text(sub, 80, 118 + rise, { size: 20, color: SOFT, alpha: k * span(t, a + 0.25, a + 0.7) });
}

// ---- the sealed file as dots ----

const PITCH = 8, COLS = 117, FX = 80, FY = 156;
const ink = (name) => (name === "lattice" || name === "sign-lattice" ? LATTICE : name === "curve" || name === "sign-curve" ? CURVE : INK);

function load(data, scale) {
  run = data;
  bytes = Uint8Array.from(atob(run.file), (x) => x.charCodeAt(0));
  part = Object.fromEntries(run.parts.map(([name, at, size]) => [name, { at, size }]));
  // Three blocks with a free row between them: the locks, the content, the signature.
  const starts = [0, part.nonce.at, part["sign-lattice"].at, bytes.length];
  cells = [];
  let row = 0;
  for (let b = 0; b < 3; b++) {
    for (let i = starts[b]; i < starts[b + 1]; i++) {
      const n = i - starts[b];
      cells[i] = { x: FX + (n % COLS) * PITCH, y: FY + (row + Math.floor(n / COLS)) * PITCH, block: b };
    }
    row += Math.ceil((starts[b + 1] - starts[b]) / COLS) + 1;
  }
  for (const [name, at, size] of run.parts) for (let i = at; i < at + size; i++) { cells[i].part = name; cells[i].ink = ink(name); }
  const canvas = document.getElementById("stage");
  canvas.width = W * scale; canvas.height = H * scale;
  c = canvas.getContext("2d");
  c.scale(scale, scale);
}
const side = (v) => 1.8 + 4.7 * (v / 255);
function dot(x, y, v, color) { const s = side(v); c.fillStyle = color; c.fillRect(x + (PITCH - s) / 2, y + (PITCH - s) / 2, s, s); }

function field({ alpha = 1, only, dim = 0, dimmed = () => false, hollow = 0, changed = false, skip = () => false } = {}) {
  for (let i = 0; i < bytes.length; i++) {
    const q = cells[i];
    if ((only && !only(q, i)) || skip(q, i)) continue;
    c.globalAlpha = alpha * (dimmed(q, i) ? 1 - dim : 1);
    const v = changed && i === run.changed.at ? bytes[i] ^ 1 : bytes[i];
    if (hollow && q.ink === CURVE) {
      const fall = clamp(hollow * 1.6 - noise(i) * 0.6);
      c.globalAlpha *= 1 - fall;
      dot(q.x + (noise(i + 9000) - 0.5) * 26 * fall, q.y + 60 * fall * fall, v, CURVE);
    } else dot(q.x, q.y, v, q.ink);
  }
  c.globalAlpha = 1;
}

// ---- the two kinds of maths ----

const B1 = [47, -13], B2 = [15, 43];
const node = (i, j, ox, oy) => [ox + i * B1[0] + j * B2[0], oy + i * B1[1] + j * B2[1]];
function lattice(x, y, w, h, t, alpha) {
  if (alpha <= 0) return;
  c.save(); c.beginPath(); c.rect(x, y, w, h); c.clip();
  const ox = x + 74, oy = y + 196, grow = span(t, 0, 1.4);
  for (let i = -9; i < 14; i++) for (let j = -9; j < 10; j++) {
    const [a, b] = node(i, j, ox, oy);
    const far = Math.hypot(a - ox, b - oy) / 560;
    disc(a, b, 2.6 * out(clamp(grow * 2 - far)), LATTICE, alpha * 0.55);
  }
  // Steps along the two directions to one lattice point, then a small push away from it.
  const stops = [[0, 0], [1, 0], [2, 0], [2, 1], [3, 1], [4, 1], [4, 2]].map(([i, j]) => node(i, j, ox, oy));
  const walk = span(t, 1.2, 3.6) * (stops.length - 1);
  for (let n = 0; n < stops.length - 1; n++) {
    const k = ease(clamp(walk - n));
    if (k > 0) line([stops[n], along(stops[n], stops[n + 1], k)], LATTICE, 2.6, alpha);
  }
  disc(ox, oy, 5, LATTICE, alpha * grow);
  const goal = stops.at(-1), push = [goal[0] + 11, goal[1] - 14], k = ease(span(t, 3.7, 4.3));
  if (walk >= stops.length - 1.01) disc(goal[0], goal[1], 5, LATTICE, alpha);
  if (k > 0) {
    line([goal, along(goal, push, k)], INK, 2, alpha);
    disc(...along(goal, push, k), 5.5, INK, alpha);
    const s = span(t, 4.3, 4.9);
    disc(goal[0], goal[1], mix(8, 25, out(s)), LATTICE, alpha * Math.min(1, s * 3), 2);
  }
  c.restore();
}

// y² = x³ + Ax² + x, the shape of Curve25519 with a small A, so that it fits a picture.
const A = 2.35;
const rhs = (x) => x * x * x + A * x * x + x;
function add([x1, y1], [x2, y2]) {
  const m = x1 === x2 && y1 === y2 ? (3 * x1 * x1 + 2 * A * x1 + 1) / (2 * y1) : (y2 - y1) / (x2 - x1);
  const x3 = m * m - A - x1 - x2;
  return [x3, m * (x1 - x3) - y1];
}
const HOPS = (() => {
  // The starting point whose first multiples stay inside the picture and apart from each other.
  let best = [], score = -1;
  for (let x = -2.2; x < 1.7; x += 0.004) for (const s of [1, -1]) {
    if (rhs(x) < 0.001) continue;
    const p = [x, s * Math.sqrt(rhs(x))], list = [p, add(p, p)];
    while (list.length < 6) list.push(add(list.at(-1), p));
    if (!list.every(([a, b]) => a < 1.6 && Math.abs(b) < 3.7)) continue;
    let near = 9;
    list.forEach((a, i) => list.slice(i + 1).forEach((b) => (near = Math.min(near, Math.hypot((a[0] - b[0]) * 2, a[1] - b[1])))));
    if (near > score) [best, score] = [list, near];
  }
  return best;
})();
function curve(x, y, w, h, t, alpha) {
  if (alpha <= 0) return;
  const at = ([a, b]) => [x + ((a + 2.35) / 4.35) * w, y + h / 2 - (b / 8.6) * h];
  c.save(); c.beginPath(); c.rect(x, y, w, h); c.clip();
  const root = Math.sqrt(A * A - 4), left = (-A - root) / 2, right = (-A + root) / 2;
  const branch = (a, b, n) => {
    const up = [];
    for (let i = 0; i <= n; i++) { const u = mix(a, b, (1 - Math.cos((Math.PI * i) / n)) / 2); up.push([u, Math.sqrt(Math.max(0, rhs(u)))]); }
    return up;
  };
  const loop = branch(left, right, 60), open = branch(0, 2.1, 90);
  const ring = [...loop, ...loop.map(([a, b]) => [a, -b]).reverse()].map(at);
  const arc = [...open.map(([a, b]) => [a, -b]).reverse(), ...open].map(at);
  const k = ease(span(t, 0, 1.4)), cut = (p) => p.slice(0, Math.max(2, Math.round(p.length * k)));
  line([at([-9, 0]), at([9, 0])], CURVE, 1, alpha * 0.25 * k);
  line(cut(ring), CURVE, 2.4, alpha); line(cut(arc), CURVE, 2.4, alpha);
  // Each hop: a straight line through two points meets the curve once more; mirror that point.
  const go = span(t, 1.3, 4.6) * (HOPS.length - 1);
  if (HOPS.length) disc(...at(HOPS[0]), 5, CURVE, alpha * span(t, 1.1, 1.3));
  for (let n = 1; n < HOPS.length; n++) {
    const s = clamp(go - n + 1);
    if (s <= 0) break;
    const from = at(HOPS[n - 1]), third = at([HOPS[n][0], -HOPS[n][1]]), to = at(HOPS[n]);
    const old = clamp(go - n), pale = alpha * mix(0.9, 0.28, old);
    line([from, along(from, third, ease(clamp(s * 1.8)))], CURVE, 1.5, pale);
    if (s > 0.55) { line([third, along(third, to, ease((s - 0.55) / 0.45))], CURVE, 1.5, pale, [2, 5]); }
    disc(...to, n === HOPS.length - 1 ? 5.5 : 4, n === HOPS.length - 1 ? INK : CURVE, alpha * span(s, 0.9, 1));
    if (n === HOPS.length - 1) disc(...to, mix(8, 25, out(span(t, 4.6, 5.2))), CURVE, alpha * Math.min(1, span(t, 4.6, 5.2) * 3), 2);
  }
  c.restore();
}

// ---- scenes ----

// A page of dots, w by h of them, with the note on it once they are gone.
function page(x, y, w, h, color, cleared, alpha, seed) {
  if (alpha <= 0) return;
  c.globalAlpha = alpha; c.fillStyle = "#f3f7f3"; c.fillRect(x - 14, y - 14, w * PITCH + 28, h * PITCH + 28);
  c.strokeStyle = INK; c.lineWidth = 1.5; c.strokeRect(x - 14, y - 14, w * PITCH + 28, h * PITCH + 28);
  text(run.note.trim(), x + (w * PITCH) / 2, y + (h * PITCH) / 2 + 9, { size: 26, weight: 600, align: "center", alpha: alpha * span(cleared, 0.55, 1) });
  for (let i = 0; i < w * h; i++) {
    const gone = clamp(cleared * 1.8 - noise(seed + i) * 0.8);
    if (gone >= 1) continue;
    c.globalAlpha = alpha * (1 - gone);
    dot(x + (i % w) * PITCH, y + Math.floor(i / w) * PITCH, bytes[(i + seed) % bytes.length], color);
  }
  c.globalAlpha = 1;
}
function copied(t) {
  const alpha = show(t, 0, 5.6, 0.4);
  if (alpha <= 0) return;
  caption(t, 0.1, 5.6, "Copy a locked file today. Open it years later.", "A large quantum computer could undo a lock that uses only the older public-key maths.");
  const w = 30, h = 22, y = 270, x0 = 150, x1 = 860;
  line([[x0 - 14, 540], [x1 + w * PITCH + 14, 540]], INK, 1.5, alpha * span(t, 0.5, 0.9));
  text("today", x0 - 14, 572, { size: 18, color: SOFT, alpha: alpha * span(t, 0.6, 1) });
  const move = ease(span(t, 1.1, 2.8));
  if (move > 0) page(mix(x0, x1, move), y, w, h, CURVE, ease(span(t, 3.1, 4.4)), alpha, 40);
  page(x0, y, w, h, CURVE, 0, alpha, 40);
  text("years later", x1 + w * PITCH + 14, 572, { size: 18, color: SOFT, align: "right", alpha: alpha * span(t, 2.4, 2.9) });
}

function policy(t) {
  const alpha = show(t, 5.6, 11.2, 0.35);
  if (alpha <= 0) return;
  caption(t, 5.6, 11.2, "You name a purpose. The policy picks the locks.", "Your program holds the policy, so a file cannot ask for weaker rules.");
  const words = run.policy.split(" "), size = 28, y = 300;
  const said = [
    [["purpose", "archive"], "what the file is for", 6.5],
    [["write=hybrid-x25519"], "both kinds of maths", 7.6],
    [["signed=yes"], "must carry a signature", 8.7],
  ];
  // Two rows: the line is long, and a break after read= keeps the words large.
  const second = words.findIndex((w) => w.startsWith("signed"));
  let dx = 80;
  words.forEach((word, i) => {
    if (i === second) dx = 80;
    const row = i >= second ? 1 : 0, lit = said.find(([w]) => w.includes(word));
    const k = lit ? span(t, lit[2], lit[2] + 0.4) : 0, wide = width(word, size + 4, MONO, 400);
    const by = y + row * 160;
    text(word, dx, by, { size: size + 4, font: MONO, weight: 400, alpha: alpha * span(t, 5.8 + i * 0.08, 6 + i * 0.08) * mix(0.42, 1, lit ? k : 0) });
    if (lit) {
      const first = lit[0][0] === word, last = lit[0].at(-1) === word;
      line([[dx, by + 14], along([dx, by + 14], [dx + wide + (last ? 0 : 18), by + 14], out(k))], INK, 2.5, alpha * Math.min(1, k * 4));
      if (first) text(lit[1], dx, by + 46, { size: 20, color: SOFT, alpha: alpha * k });
      if (word.startsWith("write")) {
        const m = out(span(t, 7.9, 8.5));
        disc(dx + wide - 30, by - 44, 9 * m, LATTICE, alpha); disc(dx + wide - 8, by - 44, 9 * m, CURVE, alpha);
      }
    }
    dx += wide + 18;
  });
}

const BOX = { y: 168, w: 440, h: 330, l: 80, r: 760 };
function locks(t) {
  const alpha = show(t, 11.2, 21.6, 0.4);
  if (alpha <= 0) return;
  caption(t, 11.2, 16.6, "Two locks, from two kinds of maths.", "One is made to resist quantum computers. The other has years of use behind it.");
  caption(t, 16.6, 21.6, "Both secrets are mixed. Neither is enough alone.", "The result wraps the key of this one file.");
  lattice(BOX.l, BOX.y, BOX.w, BOX.h, t - 11.3, alpha);
  curve(BOX.r, BOX.y, BOX.w, BOX.h, t - 11.3, alpha);
  const label = alpha * span(t, 11.9, 12.4);
  text("ML-KEM-768", BOX.l, 538, { size: 24, weight: 600, color: LATTICE, alpha: label });
  text("a point pushed slightly off a lattice", BOX.l, 566, { size: 18, color: SOFT, alpha: label });
  text("X25519", BOX.r, 538, { size: 24, weight: 600, color: CURVE, alpha: label });
  text("a point reached by hops along a curve", BOX.r, 566, { size: 18, color: SOFT, alpha: label });
  text("Drawn in two dimensions with small numbers. The real ones are far larger.", 80, 664, { size: 16, color: SOFT, alpha: label });
  // The two secrets meet and cover the 32 bytes of the file key.
  const k = ease(span(t, 16.9, 18.1)), mx = 640, my = 330;
  const l0 = [492, my], r0 = [788, my];
  if (k > 0) {
    line([l0, along(l0, [mx - 46, my], k)], LATTICE, 3, alpha); line([r0, along(r0, [mx + 46, my], k)], CURVE, 3, alpha);
  }
  const cover = span(t, 18, 19.6);
  for (let i = 0; i < 48; i++) {
    const x = mx - 32 + (i % 8) * PITCH, y = my - 24 + Math.floor(i / 8) * PITCH, on = clamp(cover * 1.6 - noise(i + 70) * 0.6);
    if (on > 0) { c.globalAlpha = alpha * on; dot(x, y, bytes[part.wrapped.at + i], INK); c.globalAlpha = 1; }
  }
  text("wrapped", mx, my + 56, { size: 18, align: "center", alpha: alpha * span(t, 18.6, 19.1) });
  text("file key", mx, my + 78, { size: 18, align: "center", alpha: alpha * span(t, 18.6, 19.1) });
}

const NOTES = [
  ["lattice", "lattice lock", "1,088 bytes", LATTICE, 0],
  ["curve", "curve lock", "32 bytes", CURVE, 0],
  ["content", "your note", "14 bytes", INK, 0],
  ["sign-lattice", "signature", "3,373 bytes, both kinds", LATTICE, 60],
];
const LX = 1066;
function build(t) {
  if (t < 21.3 || t > 28.4) return;
  caption(t, 21.6, 28.2, `The whole sealed file: ${bytes.length.toLocaleString("en")} bytes.`, "Each dot is one byte of a real file. A larger byte makes a larger dot.");
  for (let i = 0; i < bytes.length; i++) {
    const q = cells[i], late = q.block * 0.55 + noise(i) * 0.8, k = ease(span(t, 21.4 + late, 22.5 + late));
    if (k <= 0) continue;
    const blue = q.ink === LATTICE, from = q.ink === INK ? [640, 330] : [(blue ? BOX.l + 220 : BOX.r + 220) + (noise(i + 1e4) - 0.5) * 300, 333 + (noise(i + 2e4) - 0.5) * 240];
    c.globalAlpha = k;
    dot(mix(from[0], q.x, k), mix(from[1], q.y, k), bytes[i], q.ink);
  }
  c.globalAlpha = 1;
  names(t, 24.2, 28.2);
}
function names(t, a, b) {
  const ys = [FY + 20, FY + 72, FY + 124, FY + 210];
  NOTES.forEach(([name, head, size, color], i) => {
    const alpha = show(t, a + i * 0.45, b, 0.3), p = part[name];
    if (alpha <= 0) return;
    const from = cells[p.at], last = cells[p.at + p.size - 1], edge = FX + COLS * PITCH + 6, y1 = ys[i] - 5;
    // The two small parts are underlined in the free row below them, the large ones touch the edge.
    const small = name === "curve" || name === "content", y0 = small ? last.y + PITCH + 3 : name === "lattice" ? from.y + 28 : y1;
    const x0 = small ? from.x : edge;
    line([[x0, y0], [LX - 36, y0], [LX - 22, y1], [LX - 10, y1]], color, name === "content" ? 1.8 : 1.4, alpha);
    text(head, LX, ys[i], { size: 18, weight: 600, color, alpha });
    size.split(", ").forEach((s, n) => text(s, LX, ys[i] + 21 + n * 20, { size: 16, color: SOFT, alpha }));
  });
}

const STEPS = [["the policy allows it", (q, i) => i < part.signer.at], ["both signatures", (q) => q.block === 2], ["both locks", (q, i) => i >= part.reader.at && i < part.check.at], ["every byte of content", (q) => q.block === 1]];
function checks(t, a, gap, fail) {
  STEPS.forEach(([words], n) => {
    const at = a + n * gap, k = span(t, at, at + 0.25);
    if (fail !== undefined && n > fail) return;
    const y = FY + 26 + n * 44;
    text(words, LX - 2, y, { size: 17, weight: 500, color: fail === n ? CURVE : INK, alpha: k });
    if (fail === n) cross(LX - 26, y, CURVE, span(t, at + 0.55, at + 0.85)); else tick(LX - 28, y, INK, span(t, at + 0.55, at + 0.85));
  });
}
const active = (t, a, gap, last = 3) => { const n = Math.floor((t - a) / gap); return n < 0 || n > last ? -1 : n; };
function command(words, t, a, b) {
  const k = show(t, a, b, 0.25);
  if (k <= 0) return;
  let left = Math.ceil(words.join("").length * span(t, a, a + 0.7));
  words.forEach((row, i) => { text(row.slice(0, Math.max(0, left)), 80, 638 + i * 26, { size: 17, font: MONO, weight: 400, alpha: k }); left -= row.length; });
}
function note(t, a, b) {
  const k = ease(span(t, a, a + 0.9)), alpha = 1 - span(t, b - 0.3, b);
  if (k <= 0 || alpha <= 0) return;
  // The fourteen dots of the note leave the file and turn into the letters they stood for.
  const size = 40, letters = run.note.trim(), p = part.content;
  let x = 80;
  for (let i = 0; i < letters.length; i++) {
    const q = cells[p.at + i], wide = width(letters[i], size, SANS, 600);
    if (k < 1) { c.globalAlpha = 1 - span(k, 0.75, 1); dot(mix(q.x, x + wide / 2, k), mix(q.y, 566, k), bytes[p.at + i], INK); c.globalAlpha = 1; }
    text(letters[i], x, 578, { size, weight: 600, alpha: alpha * span(k, 0.7, 1) });
    x += wide;
  }
}
const OPEN = ["python -m hybrid_file_crypto open --policy policy.txt --purpose archive \\", "    --key team.key --trust alice.key.pub --in report.hfc --out copy.txt"];
function opened(t) {
  if (t < 28 || t > 36.2) return;
  caption(t, 28.2, 32.3, "Sealed in Go. Opened in Python.", "The same written format, and no shared code.");
  caption(t, 32.3, 36, "No content comes out before the last check.", "Only now does the text leave the library.");
  command(OPEN, t, 28.4, 36);
  const a = 29.1, gap = 0.95, n = active(t, a, gap), k = Math.min(span(t, 28.7, 29.1), 1 - span(t, 32.9, 33.3));
  field({ alpha: 1, dim: 0.72 * k, dimmed: n < 0 ? () => true : (q, i) => !STEPS[n][1](q, i) });
  if (t < 36) { const f = 1 - span(t, 35.7, 36); c.globalAlpha = f; checks(t, a, gap); c.globalAlpha = 1; }
  note(t, 33, 36);
}
function changed(t) {
  if (t < 36.2 || t > 42) return;
  caption(t, 36.2, 42, "Change one byte, and no content comes out.", "Only an error. Not the text, and not a part of it.");
  const q = cells[run.changed.at], a = 38, gap = 0.95, n = active(t, a, gap, 1), k = Math.min(span(t, 37.6, 38), 1 - span(t, 40.4, 40.8));
  field({ changed: t > 37, dim: 0.72 * k, dimmed: n < 0 ? () => true : (p, i) => !STEPS[n][1](p, i) });
  const r = out(span(t, 36.6, 37.1)), alpha = 1 - span(t, 41.7, 42);
  disc(q.x + 4, q.y + 4, mix(60, 12, r), CURVE, alpha * Math.min(1, span(t, 36.6, 37.1) * 2), 2.5);
  checks(t, a, gap, 1);
  const said = run.changed.message.python.replace("hfc: failed: ", "").split(". ")[0] + ".";
  text(said, 80, 578, { size: 22, weight: 600, color: CURVE, alpha: alpha * span(t, 40, 40.4) });
}
function fallen(t) {
  if (t < 42 || t > 47.4) return;
  caption(t, 42, 47.2, "If the curve falls, the lattice is meant to hold.", "And if somebody breaks the lattice, the curve is meant to hold instead.");
  field({ hollow: ease(span(t, 42.8, 44.8)), alpha: 1 - span(t, 46.9, 47.3) });
  const k = show(t, 44.6, 47.2, 0.3);
  text("A hybrid file has both halves in its lock, and in its signature if it is signed.", 80, 578, { size: 20, color: SOFT, alpha: k });
}
function together(t) {
  if (t < 47.2) return;
  const alpha = show(t, 47.2, LENGTH, 0.4);
  caption(t, 47.2, LENGTH - 0.1, "Three libraries. Each opens what the others seal.");
  const at = { go: [150, 480], python: [400, 230], typescript: [650, 480] }, names = { go: "Go", python: "Python", typescript: "TypeScript" };
  const list = Object.keys(at);
  let n = 0;
  for (const a of list) for (const b of list) {
    if (a === b || !run.opened[`${a}-${b}`]) continue;
    const p = at[a], q = at[b], dx = q[0] - p[0], dy = q[1] - p[1], d = Math.hypot(dx, dy), nx = -dy / d, ny = dx / d;
    // Start and stop where the line would meet the name, plus some air.
    const air = (name) => Math.min((width(names[name], 26, SANS, 600) / 2 + 18) / Math.max(0.01, Math.abs(dx / d)), 40 / Math.max(0.01, Math.abs(dy / d)));
    const from = [p[0] + (dx / d) * air(a) + nx * 10, p[1] + (dy / d) * air(a) + ny * 10], to = [q[0] - (dx / d) * air(b) + nx * 10, q[1] - (dy / d) * air(b) + ny * 10];
    const k = ease(span(t, 47.7 + n * 0.12, 48.4 + n * 0.12)), head = along(from, to, k);
    line([from, head], INK, 2, alpha);
    if (k >= 1) line([[head[0] - (dx / d) * 10 + nx * 6, head[1] - (dy / d) * 10 + ny * 6], head], INK, 2, alpha);
    const go = ((t - 48.4) * 0.45 + n * 0.17) % 1;
    if (t > 49) { const [x, y] = along(from, to, go), s = Math.min(1, go * 6, (1 - go) * 6); c.globalAlpha = alpha * s; c.fillStyle = PAPER; c.fillRect(x - 15, y - 15, 30, 30); }
    if (t > 49) for (let i = 0; i < 9; i++) { const [x, y] = along(from, to, go); c.globalAlpha = alpha * Math.min(1, go * 6, (1 - go) * 6); dot(x - 12 + (i % 3) * PITCH, y - 12 + Math.floor(i / 3) * PITCH, bytes[200 + n * 40 + i], i === 4 ? CURVE : LATTICE); c.globalAlpha = 1; }
    n++;
  }
  for (const name of list) text(names[name], at[name][0], at[name][1] + 9, { size: 26, weight: 600, align: "center", alpha: alpha * span(t, 47.4, 47.8) });
  const k = (d) => alpha * span(t, 48.6 + d, 49 + d);
  text("hybrid-file-crypto", 790, 300, { size: 38, weight: 600, alpha: k(0) });
  text("Seal, open and inspect files.", 790, 340, { size: 20, color: SOFT, alpha: k(0.2) });
  text("Free software, AGPL 3.0", 790, 392, { size: 20, alpha: k(0.4) });
  text("Draft format, package 0.1. Reviewed by its", 790, 432, { size: 18, color: SOFT, alpha: k(0.6) });
  text("authors only, not by an outside cryptographer.", 790, 456, { size: 18, color: SOFT, alpha: k(0.6) });
}

function draw(t) {
  c.globalAlpha = 1; c.fillStyle = PAPER; c.fillRect(0, 0, W, H);
  copied(t); policy(t); locks(t); build(t); opened(t); changed(t); fallen(t); together(t);
}
