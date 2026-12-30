// SPDX-License-Identifier: Apache-2.0 OR MIT
// Child of write_cuts.py. Only the chosen file has an interrupted write.
import assert from "node:assert/strict";
import { link } from "node:fs/promises";
import { disk, writeNew } from "../typescript/src/cli/files.ts";

const { HFC_CUT_AT, HFC_CUT_WHEN, HFC_PLACEMENT } = process.env;
if (!HFC_CUT_AT) throw new Error("Run write_cuts.py");
const diskError = HFC_CUT_WHEN === "ENOSPC" || HFC_CUT_WHEN === "EROFS";
let count = 0;
const io = {
  ...disk,
  async create(name, mode) {
    const file = await disk.create(name, mode);
    if (++count !== Number(HFC_CUT_AT)) return file;
    return {
      stat: file.stat.bind(file),
      close: file.close.bind(file),
      async writeFile(data) {
        await file.writeFile(diskError || HFC_CUT_WHEN === "prefix" ? data.slice(0, 1) : data);
        if (diskError) throw Object.assign(new Error("disk error"), { code: HFC_CUT_WHEN });
        if (HFC_CUT_WHEN !== "sync") process.kill(process.pid, "SIGKILL");
      },
      async sync() {
        await file.sync();
        process.kill(process.pid, "SIGKILL");
      },
    };
  },
};
async function noLinks() {
  throw Object.assign(new Error("no links"), { code: "ENOTSUP" });
}
const result = writeNew([
  { path: "key", data: "first", private: true },
  { path: "key.pub", data: "second", private: false },
], HFC_PLACEMENT === "copy" ? noLinks : link, io);
if (diskError) {
  await assert.rejects(result, new RegExp(HFC_CUT_WHEN));
} else {
  await result;
  throw new Error("Missed cut");
}
