// SPDX-License-Identifier: AGPL-3.0-only
// One sealed file as a paper tape, eight bytes to a column. The tape runs along the
// bottom. Above it, each part shows how it was made. draw(t) paints second t and keeps
// nothing between calls. The bytes, sizes and results come from ../film/run.json, the
// times from timeline.json, which the narration wrote.

const W = 1920, H = 1080;
const PAD = "#e9efe1", GRID = "#d3dfc8", INK = "#1c211b", SOFT = "#5a6456", CARD = "#fbfdf7";
const RED = "#c8341f", BLUE = "#1d46b4", WAX = "#1f6b4c", GOLD = "#d99a17", STONE = "#8b9685";
const SANS = '"Avenir Next", Avenir, "Segoe UI", "Helvetica Neue", Arial, sans-serif';
const MONO = 'Menlo, Consolas, "DejaVu Sans Mono", monospace';
const COL = 30, ROW = 25, ROWS = 8, TAPE = 806;
const PART = {
  format: STONE, suite: STONE, policy: STONE, "policy-version": STONE, time: STONE, purpose: STONE, signed: STONE, signer: STONE,
  readers: STONE, reader: STONE, lattice: BLUE, curve: RED, wrapped: GOLD, check: INK, nonce: GOLD, content: GOLD, "content-tag": GOLD,
  "sign-lattice": WAX, "sign-curve": WAX,
};

let c, bytes, owner, part, lines, LENGTH, opened;

const clamp = (x) => Math.max(0, Math.min(1, x));
const mix = (a, b, x) => a + (b - a) * x;
const ease = (x) => (x < 0.5 ? 4 * x ** 3 : 1 - (2 - 2 * x) ** 3 / 2);
const go = (t, a, long = 0.7) => ease(clamp((t - a) / long));
// The same "random" number for the same index in every frame.
const noise = (i) => { let x = Math.imul(i ^ 0x9e3779b9, 0x85ebca6b); x ^= x >>> 13; x = Math.imul(x, 0xc2b2ae35); return ((x ^ (x >>> 16)) >>> 0) / 2 ** 32; };
const comma = (n) => String(n).replace(/(\d)(?=(\d{3})+$)/g, "$1,");
const size = (name) => part[name][1];
const hex = (name, from, n) => Array.from(bytes.slice(part[name][0] + from, part[name][0] + from + n), (b) => b.toString(16).padStart(2, "0")).join(" ");
// The second at which a share of line i has been spoken.
const said = (i, share) => mix(lines[i].from, lines[i].to, share);

function some(alpha, paint) { if (alpha <= 0) return; c.save(); c.globalAlpha *= Math.min(1, alpha); paint(); c.restore(); }
function text(words, x, y, px, { weight = 500, color = INK, font = SANS, align = "left" } = {}) {
  c.fillStyle = color; c.font = `${weight} ${px}px ${font}`; c.textAlign = align; c.textBaseline = "alphabetic";
  c.letterSpacing = font === SANS && px > 70 ? `${-px * 0.02}px` : "0px"; c.fillText(words, x, y);
}
function line(points, color = INK, wide = 3, share = 1, dash = []) {
  let left = share * points.slice(1).reduce((n, [x, y], i) => n + Math.hypot(x - points[i][0], y - points[i][1]), 0);
  if (left <= 0) return;
  c.strokeStyle = color; c.lineWidth = wide; c.lineJoin = "round"; c.lineCap = "round"; c.setLineDash(dash); c.beginPath(); c.moveTo(...points[0]);
  for (let i = 1; i < points.length && left > 0; i++) {
    const [ax, ay] = points[i - 1], [bx, by] = points[i], long = Math.hypot(bx - ax, by - ay), k = long ? Math.min(1, left / long) : 1;
    c.lineTo(mix(ax, bx, k), mix(ay, by, k)); left -= long;
  }
  c.stroke(); c.setLineDash([]);
}
function arrow(points, color = INK, share = 1, wide = 3) {
  line(points, color, wide, share);
  if (share < 0.98) return;
  const [ax, ay] = points.at(-2), [bx, by] = points.at(-1), a = Math.atan2(by - ay, bx - ax);
  line([[bx - 15 * Math.cos(a - 0.45), by - 15 * Math.sin(a - 0.45)], [bx, by], [bx - 15 * Math.cos(a + 0.45), by - 15 * Math.sin(a + 0.45)]], color, wide);
}
function dot(x, y, r, color) { c.fillStyle = color; c.beginPath(); c.arc(x, y, r, 0, 7); c.fill(); }
function card(x, y, w, h, color = INK, fill = CARD) { c.fillStyle = fill; c.fillRect(x, y, w, h); c.strokeStyle = color; c.lineWidth = 3; c.strokeRect(x, y, w, h); }
function station(x, y, w, h, words, under, color = INK) {
  card(x, y, w, h, color); text(words, x + w / 2, y + (under ? h / 2 - 2 : h / 2 + 12), 36, { weight: 700, align: "center", color });
  if (under) text(under, x + w / 2, y + h / 2 + 32, 26, { align: "center", color: SOFT });
}
// A secret or a hash: one square for each byte. The pattern stands for "some value".
function cells(x, y, n, color, { across = 8, s = 24, seed = 1, share = 1, change = 0 } = {}) {
  for (let i = 0; i < n * share; i++) {
    const old = noise(seed * 977 + i), fresh = noise(seed * 977 + i + 5003), v = noise(i + 31) < change ? fresh : old;
    const px = x + (i % across) * s, py = y + Math.floor(i / across) * s;
    c.fillStyle = CARD; c.fillRect(px, py, s - 3, s - 3);
    c.save(); c.globalAlpha *= 0.25 + 0.75 * v; c.fillStyle = color; c.fillRect(px, py, s - 3, s - 3); c.restore();
  }
}
function head(name, what, color = INK) { text(name, 110, 168, 84, { weight: 800, color }); text(what, 112, 224, 36, { color: SOFT }); }
const cross = (x, y, r, color = RED, share = 1) => { line([[x - r, y - r], [x + r, y + r]], color, 7, clamp(share * 2)); line([[x + r, y - r], [x - r, y + r]], color, 7, clamp(share * 2 - 1)); };
const tick = (x, y, r, color = WAX, share = 1) => line([[x - r, y], [x - r * 0.25, y + r * 0.7], [x + r, y - r * 0.8]], color, 7, share);

// ---- the tape ----

function paper(x0) {
  c.fillStyle = PAD; c.fillRect(0, 0, W, H); c.strokeStyle = GRID;
  const step = 40, off = ((-x0 % step) + step) % step;
  for (let i = -1; i * step + off < W + step; i++) { c.lineWidth = Math.round((x0 + i * step + off) / step) % 5 ? 1 : 2.2; c.beginPath(); c.moveTo(i * step + off, 0); c.lineTo(i * step + off, H); c.stroke(); }
  for (let y = 0; y <= H; y += step) { c.lineWidth = (y / step) % 5 ? 1 : 2.2; c.beginPath(); c.moveTo(0, y); c.lineTo(W, y); c.stroke(); }
}
// middle: the column in the middle of the picture. lit: names of parts in full colour.
function tape(middle, zoom, y, lit, wash = 1) {
  const all = Math.ceil(bytes.length / ROWS), w = COL * zoom, h = ROW * zoom, x0 = W / 2 - middle * w;
  const first = Math.max(0, Math.floor(-x0 / w)), last = Math.min(all, Math.ceil((W - x0) / w));
  c.fillStyle = "rgba(28,33,27,.13)"; c.fillRect(x0 + 5, y + 8, all * w + 14, ROWS * h + 14);
  c.fillStyle = CARD; c.fillRect(x0 - 8, y - 7, all * w + 16, ROWS * h + 14);
  const words = clamp((zoom - 0.45) / 0.2);
  c.font = `500 ${17 * zoom}px ${MONO}`; c.textAlign = "center"; c.textBaseline = "middle"; c.letterSpacing = "0px";
  for (let i = first * ROWS; i < Math.min(bytes.length, last * ROWS); i++) {
    const x = x0 + Math.floor(i / ROWS) * w, py = y + (i % ROWS) * h, name = owner[i], on = lit ? lit.includes(name) : true;
    const strong = (i / bytes.length < wash ? 1 : 0) * (on ? (lit ? 0.92 : 0.62) : 0.14);
    if (strong) { c.globalAlpha = strong; c.fillStyle = PART[name]; c.fillRect(x, py, w + (zoom < 0.4 ? 0.5 : -1.5), h + (zoom < 0.4 ? 0.5 : -1.5)); c.globalAlpha = 1; }
    if (words) { c.globalAlpha = words * (on || !lit ? 1 : 0.55); c.fillStyle = strong > 0.5 ? "#fff" : INK; c.fillText(bytes[i].toString(16).padStart(2, "0"), x + w / 2, py + h / 2 + 1); c.globalAlpha = 1; }
  }
  return (at) => x0 + (at / ROWS) * w;
}
// Two lines that open a part of the tape into the picture above it.
function unfold(place, names, x1, x2, y, share, color) {
  const a = place(part[names[0]][0]), [from, long] = part[names.at(-1)], b = place(from + long);
  line([[clamp(a / W) * W, TAPE - 10], [x1, y]], color, 2.5, share); line([[clamp(b / W) * W, TAPE - 10], [x2, y]], color, 2.5, share);
}

// ---- what stands above it. Each gets the second, and where a byte of the tape is ----

const scenes = [
  { parts: null, paint() {} },
  { parts: ["policy", "purpose", "reader"], look: 21, zoom: 1.28, paint(t, place) {
    head("The header", `${comma(part.check[0])} bytes, readable by anybody`);
    const notes = [
      ["policy", "policy", hex("policy", 0, 4) + " …", said(1, 0.33), 112],
      ["purpose", "purpose", String.fromCharCode(...bytes.slice(part.purpose[0] + 1, part.purpose[0] + 8)), said(1, 0.56), 640],
      ["reader", "reader", hex("reader", 0, 4) + " …", said(1, 0.68), 1040],
    ];
    for (const [name, label, value, from, x] of notes) {
      const k = go(t, from - 0.3), at = place(part[name][0] + part[name][1] / 2);
      line([[at, TAPE - 12], [at, 700], [x + 6, 630], [x + 6, 580]], INK, 3, k);
      some(k, () => { text(label, x, 480, 34, { color: SOFT }); text(value, x, 536, 46, { weight: 700, font: MONO }); });
    }
  } },
  { parts: ["content"], look: 169, paint(t) {
    head("The file key", `${size("wrapped") - 16} random bytes, new for every file`);
    const k = go(t, said(2, 0.12), 1.2), lock = go(t, said(2, 0.3)), ask = go(t, said(2, 0.6));
    cells(130, 370, 32, GOLD, { s: 38, share: k });
    some(lock, () => { arrow([[470, 446], [700, 446]], INK, lock); card(730, 376, 480, 140); text("Annual report", 770, 462, 46, { font: MONO, weight: 700 }); });
    const shut = go(t, said(2, 0.42), 0.6);
    some(shut, () => { card(730, 376, 480, 140, GOLD, "#fff"); cells(790, 406, 28, GOLD, { across: 14, s: 27, seed: 9 }); });
    some(ask, () => { line([[290, 560], [290, 650], [1480, 650], [1480, 560]], INK, 3, ask, [4, 14]); card(1370, 376, 220, 140); text("reader", 1480, 460, 40, { weight: 700, align: "center" }); text("How does the key get there?", 885, 700, 38, { weight: 700, align: "center" }); });
  } },
  { parts: ["curve"], look: 154, paint(t, place) {
    head("X25519", `${size("curve")} bytes in the file`, RED);
    const X = (x) => 1100 + x * 230, Y = (y) => 410 - y * 64, a = -1.5, b = 1;
    unfold(place, ["curve"], 760, 1720, 752, go(t, lines[3].from), RED);
    // y² = x³ − 1.5x + 1, and seven real additions of one point on it.
    const root = -1.4756, bend = [];
    for (let i = -120; i <= 120; i++) { const x = root + (2.62 - root) * (i / 120) ** 2; bend.push([X(x), Y(Math.sign(i) * Math.sqrt(Math.max(0, x ** 3 + a * x + b)))]); }
    line(bend, STONE, 4, go(t, lines[3].from, 1.2));
    const P = [2.45, Math.sqrt(2.45 ** 3 + a * 2.45 + b)], hops = [P];
    for (let i = 1; i < 7; i++) { const [x, y] = hops.at(-1), l = i === 1 ? (3 * x * x + a) / (2 * y) : (y - P[1]) / (x - P[0]), nx = l * l - x - P[0]; hops.push([nx, l * (P[0] - nx) - P[1]]); }
    const walk = clamp((t - said(3, 0.3)) / (said(3, 0.66) - said(3, 0.3))) * 6, count = clamp((t - said(3, 0.74)) / (said(3, 0.97) - said(3, 0.74))) * 7;
    hops.forEach(([x, y], i) => { if (i && walk > i - 1) line([[X(hops[i - 1][0]), Y(hops[i - 1][1])], [X(x), Y(y)]], RED, 2.5, ease(clamp(walk - i + 1))); });
    hops.forEach(([x, y], i) => {
      if (walk >= i && walk > 0) dot(X(x), Y(y), i === 0 || i === 6 ? 14 : 8, RED);
      if (count > i) { dot(X(x), Y(y), 22, RED); text(String(i + 1), X(x), Y(y) + 10, 28, { weight: 800, color: "#fff", align: "center" }); }
    });
    some(go(t, said(3, 0.34)), () => { text("start and end are public", 112, 420, 36); text("the number of steps is secret", 112, 472, 36, { weight: 700 }); });
    some(go(t, said(3, 0.76)), () => { text("Shor’s algorithm finds it.", 112, 572, 36, { color: RED, weight: 700 }); text("It needs a large quantum computer.", 112, 624, 36, { color: RED }); });
  } },
  { parts: ["lattice"], look: 84, paint(t, place) {
    head("ML-KEM-768", `${comma(size("lattice"))} bytes in the file`, BLUE);
    unfold(place, ["lattice"], 760, 1780, 752, go(t, lines[4].from), BLUE);
    c.save(); c.beginPath(); c.rect(760, 70, 1020, 682); c.clip();
    const at = (i, j) => [1270 + i * 126 + j * 47, 410 + j * 92 - i * 26], show = go(t, lines[4].from, 1.2);
    for (let i = -7; i <= 7; i++) for (let j = -5; j <= 5; j++) { const [x, y] = at(i, j), near = Math.hypot(x - 1270, y - 410); if (near < show * 900) dot(x, y, 6, STONE); }
    const [ox, oy] = at(0, 0), [px, py] = at(2, -1), qx = px + 31, qy = py + 24, off = go(t, said(4, 0.44), 0.8);
    const hid = go(t, said(4, 0.18), 0.8);
    const lost = go(t, said(4, 0.6), 0.8);
    some(1 - lost, () => { line([[ox, oy], [px, py]], BLUE, 4, hid); if (hid > 0.95) { dot(px, py, 11, BLUE); line([[px, py], [qx, qy]], RED, 5, off); } });
    if (off > 0.9) dot(qx, qy, 12, RED);
    some(lost, () => { for (let n = 0; n < 9; n++) { const [x, y] = at(Math.round(noise(n + 60) * 4) - 1, Math.round(noise(n + 90) * 4) - 3); line([[qx, qy], [x, y]], BLUE, 2.5, go(t, said(4, 0.62) + n * 0.22, 0.5), [5, 9]); } });
    c.restore();
    some(go(t, said(4, 0.2)), () => { text("a point of the lattice", 112, 420, 36, { color: BLUE, weight: 700 }); });
    some(off, () => { text("plus small errors", 112, 472, 36, { color: RED, weight: 700 }); text("The real one has 768 coordinates,", 112, 560, 32, { color: SOFT }); text("counted modulo 3,329.", 112, 604, 32, { color: SOFT }); });
    some(lost, () => text("Which point was it?", 112, 700, 40, { weight: 700 }));
  } },
  { parts: ["lattice", "curve"], look: 146, paint(t) {
    head("One hash for both", "X-Wing combines them with SHA3-256");
    const k = go(t, lines[5].from), mixd = go(t, said(5, 0.3)), broke = go(t, said(5, 0.55));
    some(k, () => {
      text("ML-KEM secret", 330, 330, 34, { weight: 700, color: BLUE, align: "right" }); cells(360, 294, 32, BLUE, { across: 16, s: 26, seed: 3 });
      text("X25519 secret", 330, 420, 34, { weight: 700, color: RED, align: "right" }); cells(360, 384, 32, RED, { across: 16, s: 26, seed: 4 });
      text("X25519 public values", 772, 512, 32, { color: SOFT, align: "right" }); text("a fixed label", 772, 566, 32, { color: SOFT, align: "right" });
    });
    for (const y of [320, 410, 500, 554]) arrow([[796, y], [930, 440]], INK, mixd, 2.5);
    some(mixd, () => station(940, 380, 270, 120, "SHA3-256"));
    some(go(t, said(5, 0.42)), () => { arrow([[1222, 440], [1340, 440]]); cells(1370, 390, 32, INK, { s: 26, seed: 5 }); text("one shared secret", 1370, 540, 34, { weight: 700 }); });
    some(broke, () => { line([[352, 398], [790, 398]], RED, 6, broke); text("If one is broken, the other is meant to hold.", 112, 690, 40, { weight: 700 }); });
  } },
  { parts: ["wrapped"], look: 159, paint(t, place) {
    head("HPKE", "wraps the file key for one reader (RFC 9180)");
    unfold(place, ["wrapped"], 1170, 1482, 548, go(t, said(6, 0.45)), GOLD);
    text("shared secret", 130, 356, 34, { weight: 700 }); cells(130, 376, 32, INK, { s: 26, seed: 5 });
    text("file key", 450, 356, 34, { weight: 700 }); cells(450, 376, 32, GOLD, { s: 26 });
    const k = go(t, said(6, 0.25)), more = go(t, said(6, 0.62));
    arrow([[680, 424], [770, 424]], INK, k); some(k, () => station(780, 364, 250, 120, "HPKE", "AES-256-GCM"));
    arrow([[1044, 424], [1150, 424]], INK, go(t, said(6, 0.4)));
    some(go(t, said(6, 0.45)), () => { cells(1170, 376, 48, GOLD, { across: 12, s: 26, seed: 6 }); text("reader 1", 1170, 356, 34, { weight: 700 }); text(`${size("wrapped")} bytes: key and tag`, 1170, 524, 30, { color: SOFT }); });
    for (let i = 0; i < 2; i++) some(more, () => { text(`reader ${i + 2}`, 1560, 356 + i * 190, 34, { color: SOFT, weight: 700 }); cells(1560, 376 + i * 190, 48, GOLD, { across: 12, s: 26, seed: 12 + i }); });
    some(more, () => { text("the same file key, wrapped again", 130, 600, 36); text("up to 64 readers", 130, 652, 36, { weight: 700 }); });
  } },
  { parts: ["check"], look: 164, paint(t, place) {
    head("Header tag", "HKDF and HMAC with SHA-256");
    const a = go(t, said(7, 0.02)), b = go(t, said(7, 0.2)), d = go(t, said(7, 0.45)), flip = go(t, said(7, 0.66), 1), late = go(t, said(7, 0.82), 0.8);
    unfold(place, ["check"], 1000, 1208, 660, b, INK);
    text("file key", 130, 300, 34, { weight: 700 }); cells(130, 320, 32, GOLD, { s: 26 });
    arrow([[360, 372], [446, 372]], INK, a); some(a, () => { station(460, 318, 190, 108, "HKDF"); });
    arrow([[664, 372], [740, 372]], INK, a); some(a, () => { text("header key", 760, 300, 34, { weight: 700 }); cells(760, 320, 32, STONE, { s: 26, seed: 21 }); });
    some(b, () => { text("header", 130, 540, 34, { weight: 700 }); cells(130, 560, 60, STONE, { across: 20, s: 26, seed: 22 }); if (flip > 0) { c.fillStyle = RED; c.fillRect(130 + 7 * 26, 586, 23, 23); } });
    arrow([[666, 600], [740, 600]], flip > 0.2 ? RED : INK, b); some(b, () => station(752, 546, 190, 108, "HMAC", "", flip > 0.3 ? RED : INK));
    arrow([[862, 438], [862, 536]], INK, b); arrow([[954, 600], [990, 600]], flip > 0.5 ? RED : INK, b);
    some(b, () => { text("tag", 1000, 530, 34, { weight: 700 }); cells(1000, 550, 32, flip > 0.6 ? RED : INK, { s: 26, seed: 23, change: flip }); });
    arrow([[1104, 500], [1104, 430]], late > 0.2 ? RED : INK, d); some(d, () => station(1010, 318, 190, 108, "HKDF", "", late > 0.3 ? RED : INK));
    line([[234, 262], [234, 250], [1104, 250]], INK, 3, d); arrow([[1104, 250], [1104, 308]], INK, go(t, said(7, 0.5)));
    arrow([[1214, 372], [1310, 372]], late > 0.5 ? RED : INK, d); some(d, () => { text(late > 0.6 ? "a different content key" : "content key", 1330, 300, 34, { weight: 700, color: late > 0.6 ? RED : INK }); cells(1330, 320, 32, late > 0.6 ? RED : GOLD, { s: 26, seed: 24, change: late }); });
    some(flip, () => text("change one byte here", 130, 690, 34, { weight: 700, color: RED }));
  } },
  { parts: ["nonce", "content", "content-tag"], look: 169, paint(t) {
    head("AES-256-GCM", "one record for every 64 KiB");
    const cut = go(t, said(8, 0.2), 1), made = go(t, said(8, 0.45), 1), much = go(t, said(8, 0.72));
    for (let i = 0; i < 3; i++) {
      const x = 130 + i * (540 + cut * 60), w = i === 2 ? 400 : 540;
      c.fillStyle = CARD; c.fillRect(x, 300, w, 74); c.strokeStyle = INK; c.lineWidth = 3; c.strokeRect(x, 300, w, 74);
      some(cut, () => text(i === 2 ? "the rest" : "64 KiB", x + w / 2, 349, 34, { align: "center", weight: 700 }));
      arrow([[x + w / 2, 386], [x + w / 2, 440]], INK, made);
      some(made, () => { c.fillStyle = INK; c.fillRect(x, 456, 34, 74); c.fillStyle = GOLD; c.fillRect(x + 38, 456, w - 98, 74); c.fillStyle = WAX; c.fillRect(x + w - 56, 456, 56, 74); });
    }
    some(made, () => { text("number used once, 12 bytes", 130, 580, 30, { weight: 700 }); text("encrypted text", 1000, 580, 30, { color: "#8f6206", weight: 700, align: "center" }); text("tag, 16 bytes", 1730, 580, 30, { color: WAX, weight: 700, align: "right" }); });
    some(much, () => { text("Grover’s search would still need about 2", 130, 690, 38, { weight: 700 }); let x = 130 + c.measureText("Grover’s search would still need about 2").width; text("128", x + 2, 674, 26, { weight: 700 }); x += c.measureText("128").width; text(" steps, one after another.", x + 4, 690, 38, { weight: 700 }); });
  } },
  { parts: ["content-tag"], look: 170, paint(t) {
    head("Order is checked too", "each tag also covers the number and a last mark");
    const row = (y, items, words, from, share = 1) => some(go(t, from), () => {
      items.forEach(([n, end], i) => { const x = 130 + i * 250; c.fillStyle = GOLD; c.fillRect(x, y, 220, 78); text(String(n), x + 28, y + 52, 40, { weight: 800, color: "#fff" }); if (end) { c.fillStyle = INK; c.fillRect(x + 206, y, 14, 78); text("last", x + 188, y + 50, 30, { weight: 700, color: "#fff", align: "right" }); } });
      text(words, 1030, y + 52, 36, { weight: 700, color: share ? RED : INK });
      if (share) cross(960, y + 39, 22, RED, clamp((t - from - 0.4) / 0.4)); else tick(960, y + 39, 24, WAX, clamp((t - from - 0.4) / 0.4));
    });
    row(290, [[0], [1], [2, 1]], "as it was written", lines[9].from, 0);
    row(400, [[1], [0], [2, 1]], "moved", said(9, 0.68)); row(510, [[0], [1], [1]], "repeated", said(9, 0.79)); row(620, [[0], [1]], "the end is missing", said(9, 0.89));
  } },
  { parts: ["sign-lattice", "sign-curve"], look: 178, paint(t) {
    const all = part["sign-lattice"][0], k = go(t, said(10, 0.06)), a = go(t, said(10, 0.2)), b = go(t, said(10, 0.32)), over = go(t, said(10, 0.5)), both = go(t, said(10, 0.8));
    head("Two signatures", `${comma(size("sign-lattice") + size("sign-curve"))} bytes at the end of the file`, WAX);
    card(110, 400, 350, 120); text(`the first ${comma(all)} bytes`, 285, 472, 34, { weight: 700, align: "center" });
    arrow([[474, 460], [560, 460]], INK, k); some(k, () => station(572, 400, 230, 120, "SHA-512"));
    arrow([[816, 440], [930, 350]], INK, a); some(a, () => station(944, 282, 330, 120, "ML-DSA-65", `${comma(size("sign-lattice"))} bytes`, BLUE));
    arrow([[816, 480], [930, 570]], INK, b); some(b, () => station(944, 510, 330, 120, "Ed25519", `${size("sign-curve")} bytes`, RED));
    line([[1290, 342], [1420, 440]], INK, 3, both); line([[1290, 570], [1420, 480]], INK, 3, both); some(both, () => { station(1430, 400, 210, 120, "both", "", WAX); tick(1700, 460, 26, WAX, go(t, said(10, 0.9))); });
    some(over, () => line([[110, 560], [110, 590], [460, 590], [460, 560]], WAX, 6, over)); some(over, () => text("nothing before them is left out", 110, 650, 34, { color: WAX, weight: 700 }));
  } },
  { parts: ["content"], look: 169, paint(t) {
    head("The reader", "one fixed order, and one way out");
    const steps = [["size", "too-large"], ["structure", "bad-file"], ["policy", "not-allowed"], ["signature", "failed"], ["key", "no-key"], ["records", "failed"]];
    steps.forEach(([name, no], i) => {
      const x = 110 + i * 288, k = go(t, said(11, 0.33 + i * 0.053), 0.4);
      some(0.3 + 0.7 * k, () => station(x, 330, 220, 104, name)); some(k, () => tick(x + 192, 354, 13, WAX, k));
      if (i) arrow([[x - 62, 382], [x - 8, 382]], INK, k);
      some(k * 0.9, () => { arrow([[x + 110, 446], [x + 110, 500]], RED, 1, 2.5); text(no, x + 110, 540, 30, { font: MONO, align: "center", color: RED }); });
    });
    some(go(t, said(11, 0.7)), () => { line([[1780, 382], [1846, 382], [1846, 640], [1090, 640]], WAX, 4, go(t, said(11, 0.7), 0.9)); });
    some(go(t, said(11, 0.8)), () => { card(620, 592, 450, 100, WAX); text("Annual report", 845, 658, 46, { font: MONO, weight: 700, align: "center" }); });
  } },
  { parts: null, look: 296, paint(t) {
    const names = ["Go", "Python", "TypeScript"], keys = ["go", "python", "typescript"];
    head("Three programs", "every one opened what every one sealed");
    names.forEach((n, i) => {
      some(go(t, said(12, 0.08 + i * 0.1)), () => { text(n, 780, 408 + i * 120, 44, { weight: 700, align: "right" }); text(n, 960 + i * 280, 306, 44, { weight: 700, align: "center" }); });
      names.forEach((_, j) => { if (opened[`${keys[i]}-${keys[j]}`]) some(go(t, said(12, 0.5) + (i * 3 + j) * 0.14, 0.4), () => { card(860 + j * 280, 344 + i * 120, 200, 96); tick(960 + j * 280, 392 + i * 120, 26, WAX, go(t, said(12, 0.5) + (i * 3 + j) * 0.14, 0.4)); }); });
    });
    text("sealed by", 112, 408, 34, { color: SOFT }); text("opened by", 112, 306, 34, { color: SOFT });
  } },
  { parts: null, look: 296, paint() {} },
];

// ---- the whole picture ----

function draw(t) {
  t = Math.max(0, Math.min(LENGTH, t));
  c.setTransform(1, 0, 0, 1, 0, 0); c.globalAlpha = 1;
  const starts = lines.map((x, i) => (i ? Math.max((lines[i - 1].to + x.from) / 2 - 0.35, x.from - 0.8) : 0));
  const now = starts.reduce((n, s, i) => n + (i ? go(t, s, 0.9) : 0), 0), i = Math.round(now), whole = bytes.length / ROWS / 2, small = 1760 / (COL * whole * 2);
  // The tape is seen whole at both ends of the film.
  const spot = (n) => (n === 0 || n >= 12 ? { m: whole, z: small, y: n >= 13 ? 700 : n === 12 ? 880 : 500 } : { m: scenes[n].look, z: scenes[n].zoom ?? 1, y: TAPE });
  const from = spot(Math.floor(now)), to = spot(Math.min(13, Math.ceil(now))), k = now - Math.floor(now);
  let m = mix(from.m, to.m, k), z = Math.exp(mix(Math.log(from.z), Math.log(to.z), k)), y = mix(from.y, to.y, k);
  if (i === 0) { const back = go(t, said(0, 0.02), 2.4); z *= Math.exp(mix(Math.log(3.4 / small), 0, back)); m = mix(8.5, m, ease(clamp((back - 0.1) / 0.9)) ** 0.6); y = mix(250, y, back); }
  paper(now * W * 0.9 + m * 2);
  const lit = scenes[i].parts;
  const place = tape(m, z, y, lit, i === 0 ? clamp((t - said(0, 0.42)) / 1.2) : 1);
  for (const n of new Set([Math.floor(now), Math.min(13, Math.ceil(now))])) {
    const slide = (n - now) * W;
    c.save(); c.translate(slide, 0); scenes[n].paint(t, (at) => place(at) - slide); c.restore();
  }
  some(1 - now * 2, () => {
    some(go(t, said(0, 0.3)), () => text(`${comma(bytes.length)} bytes`, W / 2, 380, 130, { weight: 800, align: "center" }));
    some(go(t, said(0, 0.5)), () => { for (const [name, words, side] of [["lattice", "the key, hidden", 1], ["sign-lattice", "the signatures", 1]]) { const x = place(part[name][0] + part[name][1] / 2); line([[x, 540], [x, 600]], PART[name], 4); text(words, x, 650, 38, { weight: 700, color: PART[name], align: "center" }); } });
  });
  some((now - 12.4) * 2, () => {
    text("hybrid-file-crypto", 80, 300, 128, { weight: 800 });
    text("A draft. Reviewed by its authors only.", 86, 392, 50, { weight: 600 });
    text("Go, Python and TypeScript. Free software, AGPL 3.0.", 86, 470, 42, { color: SOFT });
    text("Read the specification: kit/SPEC.md", 86, 580, 42, { font: MONO });
  });
}

function load({ run, timeline }) {
  const raw = atob(run.file);
  bytes = Uint8Array.from(raw, (x) => x.charCodeAt(0));
  part = Object.fromEntries(run.parts.map(([name, from, long]) => [name, [from, long]]));
  owner = Array(bytes.length); for (const [name, from, long] of run.parts) owner.fill(name, from, from + long);
  lines = timeline.lines; LENGTH = timeline.seconds; opened = run.opened;
  const stage = document.getElementById("stage"); stage.width = W; stage.height = H; c = stage.getContext("2d");
}
function shoot(t) { draw(t); return document.getElementById("stage").toDataURL("image/png"); }
