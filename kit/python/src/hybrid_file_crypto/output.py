# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Stage each output, then give it a name without replacing an existing file."""

import errno
import os
import re
import signal
import stat
import threading
import uuid
from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path, PurePath, PureWindowsPath
from types import FrameType

PRIVATE = 0o600
ORDINARY = 0o666


def check_name(path: PurePath) -> None:
    """Windows can open a device even when the path includes a directory."""
    if not isinstance(path, PureWindowsPath):
        return
    normal = path.as_posix()
    relative = re.sub(r"^[a-zA-Z]:", "", normal.removeprefix("//?/"))
    device = re.compile(
        r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]) *(?:\.|$)", re.I | re.ASCII
    )
    if (
        normal.startswith("//./")
        or ":" in relative
        or any(device.match(part) for part in relative.split("/"))
    ):
        raise OSError(
            errno.EINVAL, "Choose an ordinary file name instead of a Windows device name."
        )


def write_all(outputs: Iterable[tuple[Path, bytes, int]]) -> None:
    """Roll back the files we made if a later write fails.

    Raises FileExistsError if one is there already.
    """
    interrupted = False

    def stop(number: int, frame: FrameType | None) -> None:
        # Raising here can split an exclusive create from its cleanup.
        nonlocal interrupted
        interrupted = True

    with ExitStack() as stack:
        if threading.current_thread() is threading.main_thread():
            for number in (signal.SIGINT, signal.SIGTERM):
                previous = signal.getsignal(number)
                if previous is not None:
                    signal.signal(number, stop)
                    stack.callback(signal.signal, number, previous)
        # ExitStack tries every name even if an earlier removal fails.
        with ExitStack() as rollback:
            placed = []
            for path, content, mode in outputs:
                if interrupted:
                    raise InterruptedError(errno.EINTR, "Writing was interrupted.")
                check_name(path)
                if os.path.lexists(path):
                    raise FileExistsError
                temporary = path.with_name(f".{uuid.uuid4().hex}.tmp")
                staged = _create(temporary, content, mode)
                try:
                    staged.check()
                    if interrupted:
                        raise InterruptedError(errno.EINTR, "Writing was interrupted.")
                    file = _place(staged, path, content, mode)
                    rollback.callback(file.remove)
                    placed.append(file)
                finally:
                    staged.remove()
            for file in placed:
                file.check()
            if interrupted:
                raise InterruptedError(errno.EINTR, "Writing was interrupted.")
            rollback.pop_all()


@dataclass(frozen=True, slots=True)
class _Created:
    """Keep one identity per output. One lookup per name checks for replacements."""

    path: Path
    info: os.stat_result

    def check(self) -> None:
        if not os.path.samestat(self.info, self.path.lstat()):
            raise OSError(errno.EIO, "the output changed during the write. Check the folder")

    def remove(self) -> None:
        try:
            self.check()
        except FileNotFoundError:
            return
        self.path.unlink(missing_ok=True)


def _create(path: Path, content: bytes, mode: int) -> _Created:
    binary = getattr(os, "O_BINARY", 0)
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | binary, mode)
    with ExitStack() as cleanup:
        try:
            file = _Created(path, os.fstat(handle))
        except OSError:
            # Retry only to identify the empty file for cleanup.
            try:
                empty = _Created(path, os.fstat(handle))
                cleanup.callback(empty.remove)
            finally:
                os.close(handle)
            raise
        cleanup.callback(file.remove)
        try:
            _fill(handle, file.info, content, mode)
        finally:
            os.close(handle)
        cleanup.pop_all()
    return file


def _fill(handle: int, info: os.stat_result, content: bytes, mode: int) -> None:
    if mode == PRIVATE and os.name == "posix" and stat.S_IMODE(info.st_mode) != PRIVATE:
        raise OSError(errno.EACCES, "choose a folder that allows mode 0600")
    data = memoryview(content)
    while data:
        written = os.write(handle, data[: 1 << 20])
        if written == 0:
            raise OSError(errno.EIO, "the write made no progress")
        data = data[written:]
    os.fsync(handle)


def _place(staged: _Created, path: Path, content: bytes, mode: int) -> _Created:
    """Claim the final name without replacing a file that arrived meanwhile."""
    if os.name == "nt":
        os.rename(staged.path, path)
        return _Created(path, staged.info)
    try:
        os.link(staged.path, path)
    except FileExistsError:
        raise
    except OSError as error:
        if not isinstance(error, PermissionError) and error.errno not in {
            errno.ENOSYS,
            errno.ENOTSUP,
            errno.EOPNOTSUPP,
        }:
            raise
        # Without hard links, readers may see the copy before the command exits.
        return _create(path, content, mode)
    return _Created(path, staged.info)
