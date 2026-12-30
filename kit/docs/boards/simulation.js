// SPDX-License-Identifier: Apache-2.0 OR MIT
// Shows the board at a given second. draw(t) depends on t alone, so the
// page, the GIF and the video come from the same frames.
const LENGTH = 18, SVG = "http://www.w3.org/2000/svg", RED = "#c92a2a", GREEN = "#2b8a3e", BLUE = "#1864ab";
const SAYS = [
  [0.2, "The purpose is looked up in the policy. That fixes the algorithms and asks for a signature."],
  [1.1, "F = 32 bytes from the system's random generator"],
  [2.0, "Two secrets for the same reader. One rests on lattices, one on an elliptic curve."],
  [3.3, "one secret = SHA3-256(secret 1 | secret 2 | one-time key | reader's key | label)"],
  [4.2, "wrapped F = HPKE.Seal(info = version | suite | reader ID, F)"],
  [5.2, "H = format | suite | policy ID | time | purpose | signer ID | readers"],
  [5.7, "header key = HKDF(F, \" header\")       M = HMAC(header key, H)"],
  [6.5, "payload key = HKDF(F, \" payload\" | M), so records cannot move under another header"],
  [7.3, "record = nonce | AES-256-GCM(payload key, piece, number | last)"],
  [8.1, "D = SHA-512(H | M | records), signed by both halves in the way of RFC 10073"],
  [10, "Open works in a fixed order. No content is returned before the last check."],
  [13.1, "All checks passed. It returns: Annual report"],
  [13.9, "Now change one of the 4,744 bytes, the one at offset 1,344"],
  [15.7, "The signatures no longer match. Open stops here and returns an error, no content."],
];
let marks, layer, plan;
const span = (t, a, d) => Math.max(0, Math.min(1, (t - a) / d));
const ease = (k) => k * k * (3 - 2 * k);
const make = (name, attributes, parent = layer) => {
  const node = document.createElementNS(SVG, name);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  return parent.appendChild(node);
};
const write = (x, y, words, size, color, anchor = "start") => {
  const node = make("text", { x, y, "font-size": size, fill: color, "text-anchor": anchor, "font-family": "Excalifont, cursive" });
  node.textContent = words;
  return node;
};

// A smooth line through the points of an arrow, for the tokens to follow.
function curve(points) {
  let d = `M${points[0]}`;
  for (let i = 0; i + 1 < points.length; i++) {
    const [a, b, c, e] = [points[i - 1] ?? points[i], points[i], points[i + 1], points[i + 2] ?? points[i + 1]];
    d += `C${b[0] + (c[0] - a[0]) / 6},${b[1] + (c[1] - a[1]) / 6} ${c[0] - (e[0] - b[0]) / 6},${c[1] - (e[1] - b[1]) / 6} ${c}`;
  }
  return make("path", { d, fill: "none" });
}

function load(data) {
  plan = data;
  const svg = document.querySelector("#board svg");
  marks = [...svg.children].filter((node) => node.tagName === "g");
  if (marks.length !== plan.at.length) throw new Error("the board and its times do not match");
  marks.forEach((node, i) => {
    if (plan.kind[i] !== "arrow") return;
    const line = node.querySelector("path");
    if (!line.getAttribute("stroke-dasharray")) line.setAttribute("pathLength", 1);
  });
  // The board was exported with a margin of 16.
  layer = make("g", { transform: "translate(16 16)" }, svg);
  const fixed = make("g", {});
  layer = fixed;
  plan.moves.forEach((move) => { move.path = curve(move.pts); });
  layer = make("g", {}, fixed);
}

function tick(x, y, k) {
  make("path", { d: `M${x - 13},${y}l9,10l18,-22`, fill: "none", stroke: GREEN, "stroke-width": 4, "stroke-linecap": "round", pathLength: 1, "stroke-dasharray": 1, "stroke-dashoffset": 1 - k });
}

function checks(t, start, every, stop) {
  plan.cells.forEach(([x, w], i) => {
    const k = span(t, start + i * every, 0.25), mid = x + w / 2;
    if (k <= 0) return;
    if (i < stop) tick(mid, 770, k);
    if (i === stop) {
      make("path", { d: `M${mid - 11},759l22,22M${mid + 11},759l-22,22`, stroke: RED, "stroke-width": 4, "stroke-linecap": "round", opacity: k });
      make("rect", { x: x - 5, y: 655, width: w + 10, height: 94, rx: 20, fill: "none", stroke: RED, "stroke-width": 4, opacity: k });
    }
    if (i > stop) make("rect", { x: x - 6, y: 654, width: w + 12, height: 96, fill: "#fffefa", opacity: 0.82 * k });
  });
}

function draw(t) {
  layer.replaceChildren();
  marks.forEach((node, i) => {
    const at = plan.at[i], k = at < 0 ? 1 : ease(span(t, at, 0.35));
    if (at > 100) return;
    node.style.opacity = 0.13 + 0.87 * k;
    const line = plan.kind[i] === "arrow" && node.querySelector("path");
    if (line && line.hasAttribute("pathLength")) {
      const p = span(t, at, 0.5);
      // Before its turn the whole arrow is faint. Then it is drawn anew.
      line.setAttribute("stroke-dasharray", p > 0 && p < 1 ? "1 1" : "none");
      line.setAttribute("stroke-dashoffset", p > 0 && p < 1 ? 1 - p : 0);
    }
  });
  for (const { at, dur, path, label, color } of plan.moves) {
    const k = span(t, at, dur + 0.25);
    if (k <= 0 || k >= 1 || !label) continue;
    const { x, y } = path.getPointAtLength(path.getTotalLength() * ease(Math.min(1, k * 1.15)));
    const w = label.length * 9.5 + 20, alpha = Math.min(1, k * 8, (1 - k) * 8);
    make("rect", { x: x - w / 2, y: y - 15, width: w, height: 30, rx: 15, fill: "#ffffff", stroke: color, "stroke-width": 2, opacity: alpha });
    write(x, y + 6, label, 17, color, "middle").setAttribute("opacity", alpha);
  }
  if (t < 13.9) checks(t, 10.2, 0.42, 99);
  else {
    const k = span(t, 14, 0.4);
    make("circle", { cx: 922, cy: 571, r: 40, fill: "none", stroke: RED, "stroke-width": 4, pathLength: 1, "stroke-dasharray": 1, "stroke-dashoffset": 1 - k });
    if (k === 1) write(972, 620, "1 byte", 18, RED);
    checks(t, 14.5, 0.36, 3);
  }
  const now = SAYS.findLastIndex(([at]) => t >= at);
  if (now >= 0) {
    const [at, words] = SAYS[now], bad = now >= 12;
    make("rect", { x: 40, y: 806, width: 1525, height: 58, rx: 12, fill: bad ? "#ffe3e3" : "#f1f3f5" });
    write(62, 843, words, 24, bad ? RED : now === 11 ? GREEN : BLUE).setAttribute("opacity", span(t, at, 0.2));
  }
}
