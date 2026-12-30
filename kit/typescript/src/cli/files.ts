// SPDX-License-Identifier: Apache-2.0 OR MIT
import { link, lstat, mkdtemp, open, rmdir, stat, unlink, type FileHandle } from "node:fs/promises";
import { dirname, join } from "node:path";

/** A failure whose message is meant for the person at the keyboard. */
export class CommandError extends Error {}

export interface Output {
  readonly path: string;
  readonly data: Uint8Array | string;
  /** Use mode 0600 on POSIX. Windows inherits the folder's access rules. */
  readonly private: boolean;
}

// Device names survive a change of directory and even an added extension.
export function checkWindowsName(path: string): void {
  const normal = path.replaceAll("\\", "/");
  const relative = normal.replace(/^\/\/\?\//, "").replace(/^[a-z]:/i, "");
  const device = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]) *(?:\.|$)/i;
  if (normal.startsWith("//./") || relative.includes(":") || relative.split("/").some((part) => device.test(part))) {
    throw new CommandError("Choose an ordinary file name instead of a Windows device name.");
  }
}

export const SIZE_ADVICE = "The input is over the limit of 256 MiB of plaintext. For larger files, use the library with a higher limit.";
const TEXT_LIMIT = 1 << 20;

export async function read(path: string, limit = TEXT_LIMIT): Promise<Uint8Array> {
  if (process.platform === "win32") checkWindowsName(path);
  try {
    const file = await open(path, "r");
    try {
      return await readChunks(file, limit);
    } finally {
      await file.close();
    }
  } catch (error) {
    if (error instanceof CommandError) throw error;
    throw new CommandError(`Cannot read ${path} (${codeOf(error)}).`);
  }
}

/** The key still works, because on some systems the mode says little about who has access. */
export async function readSecret(path: string, option: string): Promise<Uint8Array> {
  const text = await read(path);
  const info = await stat(path).catch(() => undefined);
  if (process.platform !== "win32" && info?.isFile() && (info.mode & 0o066) !== 0) {
    process.stderr.write(`hfc: Other users can read or change the secret key given with ${option}. Make the file private with chmod 600.\n`);
  }
  return text;
}

interface Input {
  read(buffer: Buffer, offset: number, length: number, position: null): Promise<{ bytesRead: number }>;
}

// A device may have no known size. Fill each chunk even after short reads,
// so time and space stay linear in the number of bytes actually read.
export async function readChunks(file: Input, limit: number): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const chunk = Buffer.allocUnsafe(Math.min(65536, limit + 1 - total));
    let used = 0;
    while (used < chunk.length) {
      const { bytesRead } = await file.read(chunk, used, chunk.length - used, null);
      if (bytesRead === 0) {
        chunks.push(chunk.subarray(0, used));
        return Buffer.concat(chunks, total);
      }
      used += bytesRead;
      total += bytesRead;
      if (total > limit) {
        throw new CommandError(limit === TEXT_LIMIT
          ? "The input is over the limit of 1 MiB. Choose a smaller key or policy file."
          : SIZE_ADVICE);
      }
    }
    chunks.push(chunk);
  }
}

// Compare identities from the handle and the path before removing a file.
// This takes one lookup per output and one saved identity per name.
interface Created {
  path: string;
  dev: bigint;
  ino: bigint;
}

type Writer = Pick<FileHandle, "stat" | "writeFile" | "sync" | "close">;

export const disk = Object.freeze({
  folder: (path: string) => mkdtemp(path),
  create: (path: string, mode: number): Promise<Writer> => open(path, "wx", mode),
  stat: (path: string) => lstat(path, { bigint: true }),
  unlink: (path: string) => unlink(path),
  rmdir: (path: string) => rmdir(path),
});

async function checkName(io: typeof disk, file: Created): Promise<void> {
  const info = await io.stat(file.path);
  if (info.dev !== file.dev || info.ino !== file.ino) {
    throw new CommandError("The output changed during the write. Check the folder.");
  }
}

async function discard(io: typeof disk, file: Created): Promise<void> {
  try {
    await checkName(io, file);
    await io.unlink(file.path);
  } catch (error) {
    if (codeOf(error) !== "ENOENT") throw error;
  }
}

async function publish(
  io: typeof disk, staged: Created, output: Output, makeLink: typeof link, check: () => void,
): Promise<Created> {
  await checkName(io, staged);
  check();
  const path = output.path;
  try {
    await makeLink(staged.path, path);
    return { ...staged, path };
  } catch (error) {
    if (!["EPERM", "EACCES", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"].includes(codeOf(error))) throw error;
    check();
    return create(io, path, output);
  }
}

// Remember a signal until the pending operation settles. Rollback includes
// both halves of a key pair even if one removal fails.
export async function writeNew(outputs: readonly Output[], makeLink = link, io = disk): Promise<void> {
  const written: Created[] = [];
  let interrupted = false;
  const stop = () => { interrupted = true; };
  const check = () => {
    if (interrupted) throw new CommandError("Writing was interrupted.");
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  try {
    for (const output of outputs) {
      check();
      const { path } = output;
      if (process.platform === "win32") checkWindowsName(path);
      const folder = await io.folder(join(dirname(path), ".hfc-"));
      let failure: unknown;
      try {
        const staged = await create(io, join(folder, "output"), output);
        try {
          written.push(await publish(io, staged, output, makeLink, check));
        } finally {
          await discard(io, staged);
        }
      } catch (error) {
        failure = error;
        throw error;
      } finally {
        // An unsuccessful unlink leaves a nonempty folder. Keep the first error.
        await io.rmdir(folder).catch((error: unknown) => {
          throw remaining(failure ?? error);
        });
      }
    }
    for (const file of written) await checkName(io, file);
    check();
  } catch (error) {
    const cleanup = await Promise.allSettled(written.map((file) => discard(io, file)));
    if (cleanup.some((step) => step.status === "rejected")) throw remaining(error);
    if (error instanceof CommandError) throw error;
    if (codeOf(error) === "EEXIST") throw new CommandError("The output exists already. Choose another name.");
    throw new CommandError(`Cannot write the output (${codeOf(error)}).`);
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}

function remaining(error: unknown): CommandError {
  const reason = error instanceof CommandError ? error.message : `Cannot write the output (${codeOf(error)}).`;
  return new CommandError(`${reason} Check the folder for remaining files.`);
}

async function create(io: typeof disk, path: string, output: Output): Promise<Created> {
  const file = await io.create(path, output.private ? 0o600 : 0o666);
  let created: Created | undefined;
  try {
    try {
      const info = await file.stat({ bigint: true }).catch(async (error: unknown) => {
        // Retry for cleanup only. No data has been written.
        const { dev, ino } = await file.stat({ bigint: true });
        created = { path, dev, ino };
        throw error;
      });
      created = { path, dev: info.dev, ino: info.ino };
      if (output.private && process.platform !== "win32" && (info.mode & 0o777n) !== 0o600n) {
        throw new CommandError("Choose a folder where files can be created with mode 0600.");
      }
      await file.writeFile(output.data);
      await file.sync();
      return created;
    } finally {
      await file.close();
    }
  } catch (error) {
    if (created) await discard(io, created);
    throw error;
  }
}

function codeOf(error: unknown): string {
  return error instanceof Error && "code" in error ? String(error.code) : "unknown error";
}
