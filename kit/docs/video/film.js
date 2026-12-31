// SPDX-License-Identifier: AGPL-3.0-only
// One long table seen from above. draw(t) paints second t and keeps nothing between
// calls. The words are painted on the table and stay there. The camera travels.
// Every result, number, name and command on screen comes from run.json.

const W = 1920, H = 1080, LENGTH = 55;
const TABLE = "#f3bf3f", INK = "#1d1a16", PAPER = "#fffdf6";
const KRAFT = [190, 140, 88], INSIDE = [217, 176, 126];
const RED = { base: "#cc3322", dark: "#8f1d12", light: "#ec7b67" };
const BLUE = { base: "#1d46b4", dark: "#112c78", light: "#6d92ee" };
const WAX = { base: "#1f6b4c", dark: "#114531", light: "#4c9a78" };
const SANS = '"Avenir Next", Avenir, "Segoe UI", "Helvetica Neue", Arial, sans-serif';
const MONO = 'Menlo, Consolas, "DejaVu Sans Mono", monospace';
const PI = Math.PI;

let c, run, light, flecks, specks;

// ---- small tools ----

const clamp = (x) => Math.max(0, Math.min(1, x));
const mix = (a, b, x) => a + (b - a) * x;
// One family of easing for everything that moves: cubic.
const ease = (x) => (x < 0.5 ? 4 * x ** 3 : 1 - (2 - 2 * x) ** 3 / 2);
const go = (t, a, b) => ease(clamp((t - a) / (b - a)));
const land = (t, a, b) => 1 - (1 - clamp((t - a) / (b - a))) ** 3;
const rgb = ([r, g, b], k = 1) => `rgb(${[r, g, b].map((v) => Math.round(Math.min(255, v * k))).join(",")})`;
// The same "random" number for the same index in every frame.
const noise = (i) => { let x = Math.imul(i ^ 0x9e3779b9, 0x85ebca6b); x ^= x >>> 13; x = Math.imul(x, 0xc2b2ae35); return ((x ^ (x >>> 16)) >>> 0) / 2 ** 32; };

function at(x, y, turn, paint, size = 1) {
  c.save(); c.translate(x, y); c.rotate(turn); c.scale(size, size); paint(); c.restore();
}
function shape(points) { c.beginPath(); points.forEach(([x, y], i) => (i ? c.lineTo(x, y) : c.moveTo(x, y))); c.closePath(); }
const box = (x, y, w, h) => [[x, y], [x + w, y], [x + w, y + h], [x, y + h]];
function say(words, x, y, size, { weight = 800, color = INK, font = SANS, align = "left" } = {}) {
  c.fillStyle = color; c.font = `${weight} ${size}px ${font}`; c.textAlign = align; c.textBaseline = "alphabetic";
  c.letterSpacing = font === SANS && size > 60 ? `${-size * 0.022}px` : "0px";
  c.fillText(words, x, y);
}
// Shadows fall by height. The light is given for the table, so a turned thing turns it back.
function shadow(paint, height, turn = 0, alpha = 1) {
  const x = light.x * height, y = light.y * height;
  c.save(); c.translate(x * Math.cos(turn) + y * Math.sin(turn), y * Math.cos(turn) - x * Math.sin(turn));
  c.fillStyle = c.strokeStyle = `rgba(60,28,0,${0.3 * light.k * alpha})`; paint(); c.restore();
}

// ---- cord ----

function trace(p) { c.beginPath(); p.forEach(([x, y], i) => (i ? c.lineTo(x, y) : c.moveTo(x, y))); }
function cord(p, ink, turn, lift = () => 5, w = 21) {
  if (p.length < 2) return;
  c.lineCap = "butt"; c.lineJoin = "round";
  const high = p.map(([x, y], i) => { const h = lift(i / (p.length - 1)), sx = light.x * h, sy = light.y * h; return [x + sx * Math.cos(turn) + sy * Math.sin(turn), y + sy * Math.cos(turn) - sx * Math.sin(turn)]; });
  c.strokeStyle = `rgba(60,28,0,${0.3 * light.k})`; c.lineWidth = w; trace(high); c.stroke();
  c.strokeStyle = ink.dark; c.lineWidth = w; trace(p); c.stroke();
  c.strokeStyle = ink.base; c.lineWidth = w - 5; trace(p); c.stroke();
  // The twist of the strands.
  let left = 6;
  for (let i = 1; i < p.length; i++) {
    const [ax, ay] = p[i - 1], dx = p[i][0] - ax, dy = p[i][1] - ay, long = Math.hypot(dx, dy);
    if (long < 0.01) continue;
    const ux = dx / long, uy = dy / long;
    while (left < long) {
      const x = ax + ux * left, y = ay + uy * left, r = w / 2 - 2;
      for (const [color, shift, wide] of [[ink.dark, 0, 2.6], [ink.light, 5, 2.4]]) {
        const mx = x + ux * shift, my = y + uy * shift;
        c.strokeStyle = color; c.lineWidth = wide; c.beginPath();
        c.moveTo(mx - uy * r - ux * 5, my + ux * r - uy * 5); c.lineTo(mx + uy * r + ux * 5, my - ux * r + uy * 5); c.stroke();
      }
      left += 13;
    }
    left -= long;
  }
}
function knot(x, y, along, ink, turn, k) {
  if (k <= 0) return;
  at(x, y, along, () => {
    const loop = (s) => Array.from({ length: 25 }, (_, i) => { const a = (i / 24) * 2 * PI; return [s * (1 - Math.cos(a)) * 34 * k, Math.sin(a) * 21 * k - s * 5]; });
    cord([[0, 0], [-24 * k, 30 * k], [-52 * k, 44 * k]], ink, turn + along, () => 7, 17);
    cord([[0, 0], [20 * k, 34 * k], [44 * k, 54 * k]], ink, turn + along, () => 7, 17);
    cord(loop(1), ink, turn + along, () => 9, 17); cord(loop(-1), ink, turn + along, () => 9, 17);
    c.fillStyle = ink.dark; c.beginPath(); c.roundRect(-17, -17, 34, 34, 11); c.fill();
    c.fillStyle = ink.base; c.beginPath(); c.roundRect(-14, -14, 28, 28, 9); c.fill();
    c.strokeStyle = ink.light; c.lineWidth = 2.6; for (const s of [-6, 2, 10]) { c.beginPath(); c.moveTo(s - 5, -11); c.lineTo(s + 1, 11); c.stroke(); }
  });
}

// ---- the parcel ----

const PW = 600, PH = 450;
// depth of each flap, and the side it hangs on
const FLAPS = { left: 232, right: 232, bottom: 262, top: 322 };
const CROSS = [112, 66];
// name: the line it runs on, where the knot sits, how far each loose end reaches, and its tag
const CORDS = {
  red: { ink: RED, across: true, on: CROSS[1], knot: -150, spare: 420 },
  blue: { ink: BLUE, across: false, on: CROSS[0], knot: -104, spare: 250 },
};

function flap(side, turn, turned) {
  // turn: 0 lies open on the table, 1 is folded over the parcel
  const a = turn * PI, d = FLAPS[side], long = side === "left" || side === "right" ? PH : PW;
  const reach = d * Math.cos(a), high = d * Math.sin(a), wide = 1 + high * 0.00035, cut = 34;
  const spin = { top: 0, right: PI / 2, bottom: PI, left: -PI / 2 }[side], away = side === "left" || side === "right" ? PW / 2 : PH / 2;
  at(0, 0, spin, () => {
    const half = long / 2, tip = (half - cut) * wide;
    const poly = [[-half, -away], [half, -away], [tip, -away - reach], [-tip, -away - reach]];
    const all = turned + spin, hx = light.x * (high + 5), hy = light.y * (high + 5);
    const sx = hx * Math.cos(all) + hy * Math.sin(all), sy = hy * Math.cos(all) - hx * Math.sin(all);
    c.fillStyle = `rgba(60,28,0,${0.3 * light.k})`;
    shape([poly[0], poly[1], [poly[2][0] + sx, poly[2][1] + sy], [poly[3][0] + sx, poly[3][1] + sy]]); c.fill();
    // A flap that stands up catches the light or turns away from it.
    const facing = Math.sin(a) * ({ top: 0.16, left: 0.1, right: -0.14, bottom: -0.2 }[side]) * (turn < 0.5 ? 1 : -1);
    c.fillStyle = rgb(turn < 0.5 ? INSIDE : KRAFT, 1 + facing + (turn > 0.5 ? { top: 0.05, bottom: 0.0, left: -0.05, right: -0.05 }[side] : 0));
    shape(poly); c.fill();
    c.fillStyle = flecks; c.fill();
    c.strokeStyle = "rgba(90,50,15,.35)"; c.lineWidth = 2; c.beginPath(); c.moveTo(...poly[1]); c.lineTo(...poly[2]); c.lineTo(...poly[3]); c.lineTo(...poly[0]); c.stroke();
  });
}

function sheet(words, turned) {
  const paint = () => { shape(box(-262, -186, 524, 372)); c.fill(); };
  shadow(paint, 5, turned); c.fillStyle = PAPER; paint();
  const rows = words.trimEnd().split("\n");
  rows.forEach((row, i) => say(row, -206, -98 + i * 78, i ? 50 : 54, { font: MONO, weight: i ? 400 : 700 }));
}

function tag(words, ink, x, y, turn, turned, knotAt, size) {
  if (size <= 0) return;
  if (knotAt) { c.strokeStyle = ink.dark; c.lineWidth = 4; c.beginPath(); c.moveTo(...knotAt); c.quadraticCurveTo(knotAt[0] - 4, y, x, y); c.stroke(); }
  at(x, y, turn, () => {
    c.font = `700 44px ${SANS}`; c.letterSpacing = "0px";
    const w = words.length * 26 + 62, paint = () => { shape([[-14, -13], [8, -33], [w, -33], [w, 33], [8, 33], [-14, 13]]); c.fill(); };
    shadow(paint, 6, turned + turn); c.fillStyle = PAPER; paint();
    c.fillStyle = ink.dark; c.beginPath(); c.arc(6, 0, 6, 0, 7); c.fill();
    say(words, 26, 16, 44, { weight: 700, color: ink.base });
  }, size);
}

// One side of a cord, from the edge of the parcel to its end. s goes from 0 to 1 along it.
function side(name, first, k) {
  const { across, on, knot: middle, spare } = CORDS[name], half = across ? PW / 2 : PH / 2;
  const edge = first ? -half : half, inward = first ? 1 : -1, a = k.fold * PI;
  const join = k.cut ?? middle, long = Math.abs(join - edge) * (k.reach ?? 1) + spare * (k.spare ?? 0);
  const line = Array.from({ length: 41 }, (_, i) => {
    const s = i / 40, slack = k.slack * Math.sin(s * 9 + (first ? 0.4 : 2)) * 26 * Math.min(1, s * 3, long / 260), swing = Math.sin(a) * Math.sin(s * PI) * 60 * (first ? 1 : -1);
    const along = edge - inward * Math.cos(a) * long * s, over = on + slack + swing;
    return across ? [along, over] : [over, along];
  });
  return { line, lift: (s) => 5 + Math.sin(a) * long * s * 0.8, reach: Math.abs(join - edge), edge };
}

// state: fold {left,right,bottom,top}, red and blue {fold, spare, slack, knot, cut, reach, tag}, seal, crack, words
function parcel(x, y, turn, state) {
  const { fold, words, seal = 0, crack = 0, sealAt } = state;
  at(x, y, turn, () => {
    const names = ["red", "blue"].filter((n) => state[n]);
    const sides = names.flatMap((n) => [true, false].map((first) => ({ n, first, ...side(n, first, state[n]) })));
    const loose = ({ n }) => state[n].fold < 0.5;
    const strand = (s) => cord(s.line, CORDS[s.n].ink, turn, s.lift);
    // The knot and the tag stay on the left or upper end. A flap that opens there covers them.
    const under = (n) => fold[n === "red" ? "left" : "top"] < 0.5;
    const hang = (n) => {
      const { ink, across, knot: middle } = CORDS[n], k = state[n];
      const holder = sides.find((s) => s.n === n && s.first), part = clamp(Math.abs(middle - holder.edge) / holder.reach);
      const [kx, ky] = holder.line[Math.round(part * 40)];
      if (k.knot) knot(kx, ky, across ? 0 : PI / 2, ink, turn, k.knot);
      if (k.tag) tag(k.tag, ink, kx + (across ? mix(34, -240, k.away ?? 0) : -324), ky + (across ? 92 : -34), across ? 0.05 : -0.04, turn, k.knot ? [kx, ky] : null, k.hang);
    };
    sides.filter(loose).forEach(strand);
    names.filter(under).forEach(hang);
    const base = () => { shape(box(-PW / 2, -PH / 2, PW, PH)); c.fill(); };
    const closed = Math.min(fold.left, fold.right);
    shadow(base, mix(6, 34, closed), turn);
    c.fillStyle = rgb(INSIDE); base(); c.fillStyle = flecks; base();
    const order = ["left", "right", "bottom", "top"];
    order.filter((f) => fold[f] < 0.5).forEach((f) => flap(f, fold[f], turn));
    if (closed < 1 || fold.top < 0.97) sheet(words, turn);
    order.filter((f) => fold[f] >= 0.5).forEach((f) => flap(f, fold[f], turn));
    // Cut ends that fell on the table lie beside the parcel, not on it.
    sides.filter((s) => !loose(s)).forEach(strand);
    names.filter((n) => !under(n)).forEach(hang);
    if (seal) wax(...(sealAt ?? CROSS), seal, crack, turn, state.sealLift ?? 0);
    if (state.over) state.over();
  });
}

const OPEN = { left: 0, right: 0, bottom: 0, top: 0 }, SHUT = { left: 1, right: 1, bottom: 1, top: 1 };
const tied = (name) => ({ fold: 1, spare: 0, slack: 0, knot: 1, hang: 1, tag: run.names[name === "red" ? "old" : "new"] });
const wrap = (t, a, step = 0.28, each = 0.75) => Object.fromEntries(["left", "right", "bottom", "top"].map((f, i) => [f, go(t, a + i * step, a + i * step + each)]));
const unwrap = (t, a, step = 0.2, each = 0.7) => Object.fromEntries(["top", "bottom", "right", "left"].map((f, i) => [f, 1 - go(t, a + i * step, a + i * step + each)]));
// Both ends rise, cross over the parcel and are pulled tight in a knot.
function tie(t, a, name) {
  const pull = go(t, a + 0.65, a + 1.15);
  return { ...tied(name), fold: go(t, a, a + 0.85), spare: 1 - pull, slack: 1 - go(t, a + 0.3, a + 1.1), knot: go(t, a + 0.8, a + 1.2), hang: go(t, a + 0.85, a + 1.3) };
}
function cutAt(t, a, name, where) {
  if (t < a) return tied(name);
  const k = land(t, a, a + 0.8);
  return { ...tied(name), cut: where, fold: mix(1, 0.06, k), slack: k * 1.25, reach: mix(1, name === "red" ? 0.5 : 0.42, k) };
}
function untie(t, a, name) {
  const k = go(t, a, a + 0.9);
  return { ...tied(name), fold: 1 - k, spare: k * 0.35, slack: k, knot: 1 - go(t, a, a + 0.3), away: k };
}

// ---- wax, tools, paper strips ----

const EDGE = Array.from({ length: 60 }, (_, i) => { const a = (i / 60) * 2 * PI; return [Math.cos(a), Math.sin(a), 1 + 0.05 * Math.sin(a * 3 + 1) + 0.035 * Math.sin(a * 7) + 0.02 * Math.sin(a * 11 + 2)]; });
const CRACK = [[-6, -140], [0, -88], [14, -52], [-16, -30], [16, 2], [-14, 26], [10, 54], [-2, 88], [2, 140]];
function wax(x, y, k, crack, turned, lift) {
  const half = (s) => at(s * crack * 17, s * crack * 7, s * crack * 0.16, () => {
    if (crack) { c.beginPath(); CRACK.forEach(([px, py], i) => (i ? c.lineTo(px, py) : c.moveTo(px, py))); c.lineTo(s * 160, 140); c.lineTo(s * 160, -140); c.closePath(); c.clip(); }
    const blob = (r) => { shape(EDGE.map(([px, py, n]) => [px * r * n, py * r * n])); c.fill(); };
    shadow(() => blob(84 * k), 9 + lift * 90, turned + s * crack * 0.16);
    c.fillStyle = WAX.dark; blob(84 * k); c.fillStyle = WAX.base; blob(79 * k);
    const ring = (r, color, wide, o) => { c.strokeStyle = color; c.lineWidth = wide; c.beginPath(); c.arc(o, o, r * k, 0, 7); c.stroke(); };
    ring(58, WAX.light, 4, 1.5); ring(58, WAX.dark, 4, -1.5); ring(47, WAX.light, 3, 1.2); ring(47, WAX.dark, 3, -1.2);
    // The print of the stamp: two cords that cross.
    for (const [color, o] of [[WAX.light, 1.6], [WAX.dark, -1.6]]) {
      c.strokeStyle = color; c.lineWidth = 10 * k; c.beginPath();
      c.moveTo(-30 * k + o, 9 * k + o); c.lineTo(30 * k + o, 9 * k + o); c.moveTo(9 * k + o, -30 * k + o); c.lineTo(9 * k + o, 30 * k + o); c.stroke();
    }
    if (crack) { c.strokeStyle = "#0a2b1d"; c.lineWidth = 9; c.lineJoin = "miter"; trace(CRACK.filter(([, py]) => Math.abs(py) < 90)); c.stroke(); }
  });
  at(x, y, 0, () => { if (crack) { half(-1); half(1); } else half(1); }, 1 + lift * 0.18);
}

function stamp(x, y, high) {
  // Seen from above: a brass foot and a turned wooden handle. Closer to the eye is larger.
  at(x, y, 0, () => {
    const disc = (r, color, ox = 0, oy = 0) => { c.fillStyle = color; c.beginPath(); c.arc(ox, oy, r, 0, 7); c.fill(); };
    shadow(() => { c.beginPath(); c.arc(0, 0, 80, 0, 7); c.fill(); }, 20 + high * 330);
    disc(80, "#8a6a1f"); disc(75, "#d3a93e"); disc(66, "#b98f2c");
    disc(56, "#4a2413"); disc(52, "#7b3f22"); disc(40, "#8f4d2b", -3, -3); disc(26, "#a86239", -6, -6); disc(10, "#c98a5c", -10, -10);
  }, 1 + high * 0.75);
}

// The point is where the blades meet the cord. dir: the way the scissors point.
function scissors(x, y, dir, open) {
  at(x, y, dir - PI / 2, () => {
    const arm = (s) => {
      const blade = () => { c.beginPath(); c.moveTo(-s * 20, -200); c.lineTo(s * 24, -205); c.quadraticCurveTo(s * 34, -20, s * 5, 178); c.lineTo(-s * 6, 176); c.closePath(); c.fill(); };
      const handle = () => { c.beginPath(); c.moveTo(-s * 18, -165); c.lineTo(s * 22, -165); c.quadraticCurveTo(-s * 14, -300, -s * 34, -345); c.lineTo(-s * 78, -335); c.quadraticCurveTo(-s * 40, -260, -s * 18, -165); c.fill(); };
      const grip = () => { c.beginPath(); c.ellipse(-s * 84, -452, 66, 118, s * 0.14, 0, 7); c.ellipse(-s * 84, -452, 36, 84, s * 0.14, 7, 0, true); c.fill("evenodd"); };
      at(0, -165, -s * open, () => at(0, 165, 0, () => {
        shadow(() => { blade(); handle(); grip(); }, 34, dir - PI / 2 - s * open);
        c.fillStyle = s > 0 ? "#dfe2df" : "#c4cac8"; blade();
        c.strokeStyle = "#7f8886"; c.lineWidth = 3; c.beginPath(); c.moveTo(-s * 8, -190); c.quadraticCurveTo(s * 10, -20, -s * 2, 172); c.stroke();
        c.fillStyle = INK; handle(); grip();
      }));
    };
    arm(-1); arm(1);
    c.fillStyle = "#5d6563"; c.beginPath(); c.arc(0, -165, 14, 0, 7); c.fill();
    c.strokeStyle = "#dfe2df"; c.lineWidth = 4; c.beginPath(); c.moveTo(-8, -170); c.lineTo(8, -160); c.stroke();
  });
}
// In, one cut at second a, and out again.
function snip(t, a, x, y, dir) {
  const away = 1500 * (1 - go(t, a - 1, a - 0.15) + go(t, a + 0.2, a + 1.1));
  if (away >= 1500) return;
  scissors(x - Math.cos(dir) * away, y - Math.sin(dir) * away, dir, mix(0.3, 0.015, go(t, a - 0.16, a + 0.06)));
}

function pin(x, y, k) {
  const far = 900 * (1 - k), tipX = x - far * 0.25, tipY = y - far, lean = [-128, -176];
  c.lineCap = "round"; c.strokeStyle = `rgba(60,28,0,${0.3 * light.k})`; c.lineWidth = 7;
  c.beginPath(); c.moveTo(tipX + far * 0.2, tipY + far * 0.3); c.lineTo(tipX - 72 + far * 0.2, tipY - 96 + far * 0.3); c.stroke();
  if (k === 1) { c.fillStyle = "#4b2a0c"; c.beginPath(); c.ellipse(x, y, 9, 7, 0, 0, 7); c.fill(); }
  c.strokeStyle = "#5d6563"; c.lineWidth = 8; c.beginPath(); c.moveTo(tipX, tipY); c.lineTo(tipX + lean[0], tipY + lean[1]); c.stroke();
  c.strokeStyle = "#e9ecea"; c.lineWidth = 3; c.stroke();
  c.fillStyle = INK; c.beginPath(); c.arc(tipX + lean[0], tipY + lean[1], 32, 0, 7); c.fill();
  c.fillStyle = "#6c665e"; c.beginPath(); c.arc(tipX + lean[0] - 10, tipY + lean[1] - 11, 8, 0, 7); c.fill();
}

function strip(x, y, w, rows, turn = 0, size = 44) {
  const h = rows.length * size * 1.5 + 44;
  at(x, y, turn, () => {
    const paint = () => { shape(box(0, 0, w, h)); c.fill(); };
    shadow(paint, 9, turn); c.fillStyle = PAPER; paint();
    rows.forEach((row, i) => say(row, 42, 22 + size * (1.12 + i * 1.5), size, { font: MONO, weight: 400 }));
  });
}

// ---- the table, station by station ----

const A = [0, 0], B = [2300, 0], C = [4600, 0], D = [4600, 1700], E = [7000, 1700], F = [7000, 0], G = [9300, 0], GO = [11600, 0], PY = [11600, 1700], TS = [13900, 1700], Z = [13900, 3300];

// second it starts to move, second it arrives, where, how near
const CAMERA = [
  [0, 0, A, 1],
  [4.2, 5.5, B, 1],
  [8.4, 9.6, C, 1],
  [14.0, 15.1, D, 1],
  [21.7, 22.8, E, 1],
  [27.7, 28.7, F, 1.25],
  [32.2, 33.2, G, 1],
  [40.0, 41.0, GO, 1],
  [43.0, 44.0, PY, 1],
  [46.4, 47.4, TS, 1],
  [48.8, 49.9, Z, 1],
];
function camera(t) {
  let [x, y] = CAMERA[0][2], z = CAMERA[0][3];
  for (const [a, b, [px, py], pz] of CAMERA) { const k = b > a ? go(t, a, b) : 1; x = mix(x, px, k); y = mix(y, py, k); z = mix(z, pz, k); }
  return { x, y, z };
}

// Three days go by in the light of the window while the copy lies there.
function daylight(t) {
  const usual = { x: 0.34, y: 0.5, k: 1, night: 0 };
  const a = 8.9, b = 11.7, days = 3;
  if (t < a || t > b) return usual;
  // The first day starts and the last one ends at the usual hour.
  const day = (0.6 + mix((t - a) / (b - a), go(t, a, b), 0.5) * days) % 1, x = (day - 0.5) * 3.4;
  const dusk = clamp((Math.abs(day - 0.5) - 0.3) / 0.2);
  return { x, y: 0.5, k: 1 - dusk, night: dusk };
}

function words(at, x, y, rows, size, options) {
  rows.forEach((row, i) => say(row, at[0] - W / 2 + x, at[1] - H / 2 + y + i * size * 0.98, size, options));
}

function draw(t, target) {
  if (target) c = target;
  const eye = camera(t);
  light = daylight(t);
  c.setTransform(1, 0, 0, 1, 0, 0);
  c.fillStyle = TABLE; c.fillRect(0, 0, W, H);
  c.translate(W / 2, H / 2); c.scale(eye.z, eye.z); c.translate(-eye.x, -eye.y);
  const near = ([x, y], rx = 2000, ry = 1500) => Math.abs(eye.x - x) < rx && Math.abs(eye.y - y) < ry;
  const list = run.text, both = { red: tied("red"), blue: tied("blue") };
  c.fillStyle = specks; c.fillRect(eye.x - 1000, eye.y - 600, 2000, 1200);

  // The words come first, so that everything else can lie on them.
  if (near(A)) words(A, 110, 330, ["Some files", "must stay", "private", "for years."], 146);
  if (near(B)) words(B, 110, 200, ["Somebody can copy it today."], 122);
  if (near(C)) words(C, 1090, 330, ["A quantum", "computer", "could open it", "years later."], 112);
  if (near(D)) {
    words(D, 90, 200, ["So tie it"], 146); words(D, 1330, 200, ["twice."], 146);
    words(D, 90, 770, ["One in use", "for years."], 70, { color: RED.base }); words(D, 1330, 770, ["One made to", "resist quantum", "computers."], 70, { color: BLUE.base });
  }
  if (near(E)) words(E, 110, 878, ["Cut either one.", "The other is meant to hold."], 122);
  if (near(F)) { words(F, 272, 480, ["Sign it."], 150); words(F, 272, 612, ["The seal shows", "who sent it."], 88); }
  if (near(G)) words(G, 110, 250, ["Change one", `byte of ${run.sealed.bytes.toLocaleString("en-US")}`, "and nothing", "comes out."], 134);
  if (near(GO)) words(GO, 110, 400, ["Sealed", "in Go."], 200);
  if (near(PY)) words(PY, 110, 400, ["Opened in", "Python."], 140);
  if (near(TS)) words(TS, 110, 400, ["And in", "TypeScript."], 134);

  // 1 and 2. One sheet, one cord, one copy, and years.
  if (t < 15.2) {
    const move = go(t, 4.2, 5.5), x = mix(A[0] + 420, B[0] - 520, move), y = mix(20, 90, move);
    const first = tie(t, 3.6, "red");
    first.spare *= 0.1; first.slack *= 0.4;
    const slide = 1300 * (1 - land(t, 0, 0.9));
    parcel(x + slide, y, mix(-0.03, 0.02, move) + slide * 0.0002, { fold: wrap(t, 2.5), red: { ...first, tag: null }, words: list });
    if (t > 6.2) {
      const out = go(t, 6.4, 7.6), on = go(t, 8.4, 9.6), cut = 12.1;
      const px = mix(mix(x, B[0] + 480, out), C[0] - 435, on), py = mix(y, 40, on);
      parcel(px, py, mix(0.02, -0.03, out), { fold: unwrap(t, cut + 0.15), red: { ...cutAt(t, cut, "red", 215), tag: null }, words: list });
      snip(t, cut, px + 215, py + 60, PI / 2);
    }
  }

  // 3. The same sheet again. Two cords wait under the paper.
  const shutD = { fold: SHUT, ...both, words: list };
  if (near(D)) {
    const move = go(t, 21.7, 22.8);
    if (t < 21.7) parcel(D[0], D[1] + 45, 0, { fold: wrap(t, 14.9), red: tie(t, 16.3, "red"), blue: tie(t, 17.5, "blue"), words: list });
    else if (move < 1) parcel(mix(D[0], E[0] - 480, move), mix(D[1] + 45, E[1] - 105, move), 0, shutD);
  }
  // 4. Each cord is cut once. The other one holds.
  if (near(E) && t > 21.7) {
    const give = (a) => ({ ...SHUT, top: 1 - 0.09 * land(t, a, a + 0.25) + 0.05 * go(t, a + 0.25, a + 0.8) });
    const lx = E[0] - 480, rx = E[0] + 480 + 900 * (1 - go(t, 21.8, 23.0)), y = E[1] - 105, one = 23.9, two = 25.4;
    if (t >= 22.8) parcel(lx, y, 0, { ...shutD, fold: t < one ? SHUT : give(one), red: cutAt(t, one, "red", 215) });
    parcel(rx, y, 0, { ...shutD, fold: t < two ? SHUT : give(two), blue: cutAt(t, two, "blue", 160) });
    snip(t, one, lx + 215, y + CROSS[1], PI / 2);
    snip(t, two, rx + CROSS[0], y + 160, PI);
  }
  // 5. The seal.
  const sealX = F[0] + 345, sealY = F[1];
  if (near(F)) {
    const press = 29.8, high = 1 - go(t, press - 0.8, press) + go(t, press + 0.35, press + 1.15), off = go(t, press + 0.35, press + 1.3);
    parcel(sealX, sealY, 0.03, { fold: SHUT, ...both, words: list, seal: t < press - 0.05 ? 0 : 0.8 + 0.2 * go(t, press - 0.05, press + 0.15) });
    if (high < 2 && t > press - 0.8 - 0.4 && off < 1) stamp(sealX + CROSS[0] + 3 + (1 - go(t, press - 1.2, press - 0.2) + off) * 900, sealY + CROSS[1] + 3 - (1 - go(t, press - 1.2, press - 0.2) + off) * 500, high);
  }
  // 6. A copy of it, with one small change.
  if (t > 32.1 && near(G)) {
    const move = go(t, 32.2, 33.2), x = mix(sealX, G[0] + 500, move), y = mix(sealY, G[1] - 170, move), prick = 34.8;
    parcel(x, y, mix(0.03, -0.02, move), { fold: SHUT, ...both, words: list, seal: 1, crack: land(t, prick + 0.25, prick + 0.6), over: () => { if (t > prick - 0.7) pin(-205, 0, go(t, prick - 0.7, prick)); } });
    const said = run.changed.refused.go.said.split(/(?<=\.) /), come = go(t, prick + 0.7, prick + 1.5);
    if (t > prick + 0.7) strip(mix(G[0] - W / 2 - 1560, G[0] - W / 2 + 110, come), G[1] + 290, 1440, said, -0.012, 46);
  }
  // 7. One file, three languages.
  const first = (language) => { const all = run[language === "go" ? "sealed" : "opened"], step = language === "go" ? all : all[language]; return step.command.split(" --")[0]; };
  const spot = (at) => [at[0] + 490, at[1] - 60];
  const label = (at, language, a) => { const text = first(language); strip(at[0] - W / 2 + 110, at[1] + mix(640, 345, go(t, a, a + 0.8)), text.length * 25.3 + 84, [text], 0.008, 42); };
  if (near(GO)) { label(GO, "go", 40.4);
    const drop = go(t, 42.1, 42.5), whole = t > 42.9;
    parcel(...spot(GO), 0.02, { fold: whole ? SHUT : wrap(t, 40.1, 0.12, 0.55), red: whole ? both.red : tie(t, 40.7, "red"), blue: whole ? both.blue : tie(t, 41.0, "blue"), words: list, seal: t > 42.1 ? 1 : 0, sealLift: 3 * (1 - drop) }); }
  const opening = (at, language, a, from) => {
    const move = from ? go(t, 43.0, 44.0) : 1, [x, y] = spot(at), lift = Math.sin(PI * go(t, a, a + 1));
    const state = { fold: unwrap(t, a + 0.75, 0.12, 0.6), red: untie(t, a + 0.35, "red"), blue: untie(t, a + 0.2, "blue"), words: run.opened[language].text };
    const px = from ? mix(from[0], x, move) : x, py = from ? mix(from[1], y, move) : y;
    parcel(px, py, -0.02, state);
    const k = go(t, a, a + 1);
    wax(mix(px + CROSS[0], px - 418, k), mix(py + CROSS[1], py + 306, k), 1, 0, 0, lift);
  };
  if (t > 42.9 && near(PY)) { label(PY, "python", 43.4); opening(PY, "python", 43.8, spot(GO)); }
  if (t > 46.3 && near(TS)) { label(TS, "typescript", 46.8); opening(TS, "typescript", 46.7); }

  // 8. The address label.
  if (near(Z)) {
    at(Z[0] + 120, Z[1] + 20, -0.03, () => parcel(0, 0, 0, { fold: SHUT, red: { ...tied("red"), tag: null }, blue: { ...tied("blue"), tag: null }, words: list }), 3);
    const k = land(t, 49.3, 50.0);
    at(Z[0] - 850 - 1500 * (1 - k), Z[1] - 450 + 200 * (1 - k), -0.03 - 0.12 * (1 - k), () => {
      const paint = () => { c.beginPath(); c.roundRect(0, 0, 1190, 580, 10); c.fill(); };
      shadow(paint, mix(60, 7, k), -0.03); c.fillStyle = PAPER; paint();
      c.strokeStyle = INK; c.lineWidth = 5; c.strokeRect(24, 24, 1142, 532);
      say("hybrid-file-crypto", 66, 158, 116);
      say("Encrypts files in Go, Python and TypeScript", 70, 236, 47, { weight: 600 });
      c.fillStyle = INK; c.fillRect(24, 286, 1142, 5);
      say("A draft, reviewed", 68, 380, 72); say("by its authors only.", 68, 460, 72);
      say("Free software, AGPL 3.0", 70, 526, 40, { weight: 600 });
    });
  }

  if (light.night) { c.setTransform(1, 0, 0, 1, 0, 0); c.fillStyle = `rgba(38,24,60,${0.34 * light.night})`; c.fillRect(0, 0, W, H); }
}

function load(data) {
  run = data;
  c = document.getElementById("stage").getContext("2d", { willReadFrequently: true });
  // Fibres in the brown paper and wear on the table, drawn once.
  const tile = (size, paint) => { const page = document.createElement("canvas"); page.width = page.height = size; paint(page.getContext("2d")); return c.createPattern(page, "repeat"); };
  flecks = tile(420, (p) => {
    for (let i = 0; i < 330; i++) {
      const x = noise(i) * 420, y = noise(i + 1000) * 420, a = noise(i + 2000) * PI, l = 3 + noise(i + 3000) * 11;
      p.strokeStyle = noise(i + 4000) > 0.45 ? "rgba(96,56,20,.26)" : "rgba(255,232,196,.30)"; p.lineWidth = 1.5;
      p.beginPath(); p.moveTo(x, y); p.lineTo(x + Math.cos(a) * l, y + Math.sin(a) * l); p.stroke();
    }
  });
  specks = tile(1100, (p) => {
    for (let i = 0; i < 40; i++) { p.fillStyle = "rgba(150,92,0,.20)"; p.beginPath(); p.ellipse(noise(i + 9000) * 1100, noise(i + 9100) * 1100, 2 + noise(i + 9200) * 7, 1.6, noise(i + 9300) * PI, 0, 7); p.fill(); }
  });
}

// One frame as a PNG. While the camera is fast, several moments inside the frame are
// averaged, as a real shutter does. Without that, large type jumps instead of moving.
function shoot(t, blur) {
  const a = camera(t), b = camera(t + 1 / 60), fast = Math.hypot(b.x - a.x, b.y - a.y) + Math.abs(b.z - a.z) * W;
  const count = blur && fast > 6 ? Math.min(32, 3 + Math.round(fast / 3.5)) : 1;
  draw(t);
  if (count > 1) {
    const sum = new Uint32Array(W * H * 4);
    let frame;
    for (let i = 0; i < count; i++) {
      draw(t + i / count / 60);
      frame = c.getImageData(0, 0, W, H);
      for (let p = 0, d = frame.data; p < sum.length; p++) sum[p] += d[p];
    }
    for (let p = 0, d = frame.data; p < sum.length; p++) d[p] = Math.round(sum[p] / count);
    c.setTransform(1, 0, 0, 1, 0, 0);
    c.putImageData(frame, 0, 0);
  }
  return c.canvas.toDataURL("image/png");
}
