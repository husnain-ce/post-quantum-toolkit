// SPDX-License-Identifier: Apache-2.0 OR MIT
// Renders film.js to files. See frames.mjs for the programs it needs.
//
//   node docs/film/render.mjs              the GIF and the video
//   node docs/film/render.mjs still 24 33  single frames, to look at
import { readFile } from "node:fs/promises";
import { render } from "./frames.mjs";

const run = await readFile(new URL("run.json", import.meta.url), "utf8");

await render({
  page: new URL("film.html", import.meta.url),
  prepare: (tab, still) => tab.value(`load(${run}, ${still ? 1 : 1.5})`),
  picture: async (tab, t) => (await tab.value(`draw(${t}); document.getElementById("stage").toDataURL("image/png")`)).split(",")[1],
  name: new URL("how-it-works", import.meta.url),
  width: 960, scaler: "area", colors: 48, quality: 24,
});
