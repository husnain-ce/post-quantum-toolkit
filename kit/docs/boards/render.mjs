// SPDX-License-Identifier: Apache-2.0 OR MIT
// Renders simulation.html to files. See ../film/frames.mjs for the programs it needs.
//
//   node docs/boards/render.mjs              the GIF and the video
//   node docs/boards/render.mjs still 7 17   single frames, to look at
import { render } from "../film/frames.mjs";

const WIDTH = 1600, HEIGHT = 914;

await render({
  page: new URL("simulation.html", import.meta.url),
  async prepare(tab) {
    await tab.send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false });
    // Stop the page's own clock and hide its buttons.
    await tab.value("globalThis.still = true; document.querySelector('form').remove(); document.fonts.ready.then(() => true)");
  },
  async picture(tab, t) {
    await tab.value(`draw(${t})`);
    const clip = { x: 0, y: 0, width: WIDTH, height: HEIGHT, scale: 1 };
    return (await tab.send("Page.captureScreenshot", { format: "png", clip })).data;
  },
  name: new URL("simulation", import.meta.url),
  width: 1200, scaler: "lanczos", colors: 64, quality: 22,
});
