// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

// Run the published controls with a range input that snaps to its step.
// The clock must keep fractional frames even when the thumb does not move.
const page = readFileSync(new URL("simulation.html", import.meta.url), "utf8");
const controller = page.slice(page.indexOf("const by ="), page.indexOf("</script>"));
const step = Number(page.match(/id="time" min="0" step="([^"]+)"/)[1]);
function player(reduced = false) {
  let frame, thumb, shown;
  const time = {
    get value() { return String(thumb); },
    set value(t) { thumb = Math.round(Number(t) / step) * step; },
  };
  const controls = { time, back: {}, next: {}, play: {} };
  runInNewContext(controller, {
    document: { getElementById: id => controls[id] },
    matchMedia: () => ({ matches: reduced }),
    requestAnimationFrame: callback => { frame = callback; },
    draw: t => { shown = t; },
    LENGTH: 18, SAYS: [[0.2], [1.1], [15.7]],
  });
  return { ...controls, frame: ms => frame(ms), shown: () => shown };
}

for (const hz of [60, 120]) {
  test("one second of playback at " + hz + " Hz", () => {
    const p = player();
    for (let i = 0; i <= hz; i++) p.frame(i * 1000 / hz);
    assert.ok(Math.abs(p.shown() - 1) <= step, String(p.shown()));
    p.play.onclick();
    p.frame(5000);
    assert.equal(p.play.textContent, "Play");
    assert.ok(Math.abs(p.shown() - 1) <= step);
  });
}

test("step through captions and stop at either end", () => {
  const p = player();
  p.back.onclick();
  assert.equal(p.shown(), 0);
  p.next.onclick();
  assert.ok(p.shown() >= 0.2 && p.shown() < 1.1);
  p.back.onclick();
  assert.equal(p.shown(), 0);
  const still = player(true);
  still.next.onclick();
  assert.equal(still.shown(), 18);
  still.back.onclick();
  assert.ok(still.shown() < 15.7);
  still.time.value = 5;
  still.time.oninput();
  still.play.onclick();
  still.frame(0);
  still.frame(1000);
  assert.equal(still.shown(), 6);
});
