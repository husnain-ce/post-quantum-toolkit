// SPDX-License-Identifier: Apache-2.0 OR MIT
// Renders film.js to files. See frames.mjs for the programs it needs.
//
//   node docs/video/render.mjs              the video, the GIF and the poster
//   node docs/video/render.mjs still 12 33  single frames, to look at
import { readFile } from "node:fs/promises";
import { render } from "./frames.mjs";

const run = await readFile(new URL("run.json", import.meta.url), "utf8");

await render({
  page: new URL("film.html", import.meta.url),
  prepare: (tab) => tab.value(`load(${run}, 1)`),
  picture: async (tab, t) => (await tab.value(`draw(${t}); document.getElementById("stage").toDataURL("image/png")`)).split(",")[1],
  name: new URL("silence-is-not-a-no", import.meta.url),
  sound: new URL("narration.m4a", import.meta.url),
  poster: 2, width: 960, scaler: "area", colors: 32, quality: 23,
});
