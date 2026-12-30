// SPDX-License-Identifier: Apache-2.0 OR MIT
// Turns film.js into the video, the GIF and the poster. Needs Node 24, a headless
// Chromium and ffmpeg. The narration must be there first, see ../voice/voice.py.
//
//   node docs/inside/render.mjs                    everything
//   node docs/inside/render.mjs still 24 32.5      single frames, to look at
//   node docs/inside/render.mjs sheet 1 sheet.png  one small frame per second on one page
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ffmpeg, shoot } from "../video/frames.mjs";

const read = async (name) => JSON.parse(await readFile(new URL(name, import.meta.url), "utf8"));
const timeline = await read("timeline.json"), LENGTH = timeline.seconds, FPS = 30, TABS = 3;
const data = JSON.stringify({ run: await read("../film/run.json"), timeline });
// The part that a page can show without sound: the curve and the lattice.
const GIF = { from: timeline.lines[3].from, to: timeline.lines[5].from - 0.8, fps: 12, width: 960, colors: 64 };

const [mode, ...rest] = process.argv.slice(2);
const folder = await mkdtemp(join(tmpdir(), "hfc-inside-"));
const frame = (n) => join(folder, `${String(n).padStart(5, "0")}.png`);
const every = (from, to, fps) => Array.from({ length: Math.round((to - from) * fps) }, (_, n) => from + n / fps);
const film = (more) => shoot({ profile: join(folder, "profile"), tabs: TABS, base: import.meta.url, data, name: frame, ...more });
const file = (name) => fileURLToPath(new URL(name, import.meta.url));
const bare = ["-map_metadata", "-1", "-fflags", "+bitexact", "-flags:v", "+bitexact"];

try {
  if (mode === "still") {
    await film({ tabs: 1, times: rest.map(Number), name: (n) => `still-${rest[n]}.png` });
  } else if (mode === "sheet") {
    const times = every(0, LENGTH, 1 / Number(rest[0]));
    await film({ times });
    await ffmpeg("-i", join(folder, "%05d.png"), "-vf", `scale=480:-1:flags=area,tile=6x${Math.ceil(times.length / 6)}:padding=6:color=white`, "-frames:v", "1", rest[1]);
  } else {
    await film({ times: every(0, LENGTH, FPS) });
    const frames = ["-framerate", String(FPS), "-i", join(folder, "%05d.png")];
    await ffmpeg(...frames, "-i", file("narration.m4a"), "-map", "0:v", "-map", "1:a", "-c:a", "copy",
      "-c:v", "libx264", "-preset", "slow", "-tune", "animation", "-crf", "28", "-pix_fmt", "yuv420p", "-movflags", "+faststart", "-threads", "3", ...bare, file("inside-one-file.mp4"));
    await ffmpeg("-ss", String(GIF.from), "-t", String(GIF.to - GIF.from), ...frames, "-vf", `fps=${GIF.fps},scale=${GIF.width}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=${GIF.colors}:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle`, ...bare, file("inside-one-file.gif"));
    await film({ tabs: 1, times: [timeline.lines[7].to - 3.4], name: () => file("inside-one-file.png") });
  }
} finally {
  await rm(folder, { recursive: true, force: true, maxRetries: 5 });
}
