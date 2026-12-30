// SPDX-License-Identifier: Apache-2.0 OR MIT
// Turns film.js into files. Needs Node 24, a headless Chromium and ffmpeg.
//
//   node docs/video/render.mjs                    the video, the GIF and the poster
//   node docs/video/render.mjs still 24 32.5      single frames, to look at
//   node docs/video/render.mjs sheet 1 sheet.png  one small frame per second on one page
//   node docs/video/render.mjs draft 20 24 a.mp4  a short piece at low size
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ffmpeg, shoot } from "./frames.mjs";

const LENGTH = Number((await readFile(new URL("film.js", import.meta.url), "utf8")).match(/LENGTH = (\d+)/)[1]);
const FPS = 30, TABS = 3, POSTER = 27.4;
// The part that the README shows: two cords, two cuts.
const GIF = { from: 14.9, to: 27.8, fps: 15, width: 960, colors: 96 };

const [mode, ...rest] = process.argv.slice(2);
const folder = await mkdtemp(join(tmpdir(), "hfc-video-"));
const profile = join(folder, "profile");
const frame = (n) => join(folder, `${String(n).padStart(5, "0")}.png`);
const every = (from, to, fps) => Array.from({ length: Math.round((to - from) * fps) }, (_, n) => from + n / fps);
const bare = ["-map_metadata", "-1", "-fflags", "+bitexact", "-flags:v", "+bitexact"];
const file = (name) => fileURLToPath(new URL(name, import.meta.url));
const video = (crf) => ["-c:v", "libx264", "-preset", "slow", "-tune", "animation", "-crf", crf, "-pix_fmt", "yuv420p", "-movflags", "+faststart", "-threads", "3", ...bare];

try {
  if (mode === "still") {
    await shoot({ profile, tabs: 1, times: rest.map(Number), name: (n) => `still-${rest[n]}.png`, blur: true });
  } else if (mode === "sheet") {
    const times = every(0, LENGTH, 1 / Number(rest[0]));
    await shoot({ profile, tabs: TABS, times, name: frame });
    await ffmpeg("-i", join(folder, "%05d.png"), "-vf", `scale=480:-1:flags=area,tile=6x${Math.ceil(times.length / 6)}:padding=6:color=white`, "-frames:v", "1", rest[1]);
  } else if (mode === "draft") {
    await shoot({ profile, tabs: TABS, times: every(Number(rest[0]), Number(rest[1]), FPS), name: frame, blur: true });
    await ffmpeg("-framerate", String(FPS), "-i", join(folder, "%05d.png"), "-vf", "scale=960:-2", ...video("26"), rest[2]);
  } else {
    await shoot({ profile, tabs: TABS, times: every(0, LENGTH, FPS), name: frame, blur: true });
    const frames = ["-framerate", String(FPS), "-i", join(folder, "%05d.png")];
    await ffmpeg(...frames, "-i", file("narration.m4a"), "-map", "0:v", "-map", "1:a", "-c:a", "copy", ...video("22"), file("tied-twice.mp4"));
    await ffmpeg("-ss", String(GIF.from), "-t", String(GIF.to - GIF.from), ...frames, "-vf", `fps=${GIF.fps},scale=${GIF.width}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=${GIF.colors}:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle`, ...bare, file("tied-twice.gif"));
    await shoot({ profile: join(folder, "poster"), tabs: 1, times: [POSTER], name: () => file("tied-twice.png") });
  }
} finally {
  await rm(folder, { recursive: true, force: true, maxRetries: 5 });
}
