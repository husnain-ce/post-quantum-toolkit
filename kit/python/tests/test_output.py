# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the files left after a signal, failed write or change of owner."""

import errno
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from hybrid_file_crypto import output

_WRITE = """
import os, signal, sys
from pathlib import Path
from unittest.mock import patch
from hybrid_file_crypto import output

def sync(fd):
    global count
    count += 1
    if count == int(sys.argv[2]):
        os.kill(os.getpid(), getattr(signal, sys.argv[1]))

count = 0
with patch.object(os, "link", side_effect=PermissionError), patch.object(os, "fsync", sync):
    try:
        output.write_all([(Path("key"), b"x", 0o600), (Path("key.pub"), b"y", 0o666)])
    except InterruptedError:
        sys.exit(1)
"""


@unittest.skipUnless(os.name == "posix", "POSIX signals")
class Output(unittest.TestCase):
    def test_interrupt(self) -> None:
        for sig in ("SIGINT", "SIGTERM"):
            for step in (1, 4):
                with self.subTest(sig=sig, step=step), tempfile.TemporaryDirectory() as folder:
                    result = subprocess.run(  # noqa: S603
                        [sys.executable, "-c", _WRITE, sig, str(step)],
                        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
                        cwd=folder,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(list(Path(folder).iterdir()), [])
                    self.assertEqual(result.returncode, 1, result.stderr)


class Rollback(unittest.TestCase):
    def test_another_writer_replaced_the_first_file(self) -> None:
        for copy in (True, False):
            with tempfile.TemporaryDirectory() as folder, self.subTest(copy=copy):
                key = Path(folder) / "key"

                def pair(key=key):
                    yield key, b"ours", output.PRIVATE
                    key.rename(key.with_suffix(".moved"))
                    key.write_bytes(b"replacement")
                    raise OSError(errno.ENOSPC, "no room")

                with (
                    patch.object(os, "link", side_effect=PermissionError if copy else os.link),
                    self.assertRaises(OSError),
                ):
                    output.write_all(pair())
                self.assertTrue(key.exists())
                self.assertEqual(key.read_bytes(), b"replacement")

    def test_replacement_prevents_success(self):
        with tempfile.TemporaryDirectory() as folder:
            key = Path(folder) / "key"

            def pair():
                yield key, b"ours", output.PRIVATE
                key.rename(key.with_suffix(".moved"))
                key.write_bytes(b"replacement")

            with self.assertRaisesRegex(OSError, "output changed"):
                output.write_all(pair())
            self.assertEqual(key.read_bytes(), b"replacement")

    def test_cleanup_continues_after_an_unlink_error(self) -> None:
        for blocked in ("key", "key.pub"):
            with self.subTest(blocked=blocked):
                self.check_cleanup(blocked)

    def check_cleanup(self, blocked: str) -> None:
        with tempfile.TemporaryDirectory() as folder:
            first, second = Path(folder) / "key", Path(folder) / "key.pub"
            unlink = Path.unlink

            def remove(path, **kwargs):
                if path.name == blocked:
                    raise PermissionError
                unlink(path, **kwargs)

            def pair():
                yield first, b"a", output.PRIVATE
                yield second, b"b", output.ORDINARY
                raise InterruptedError

            with patch.object(Path, "unlink", remove), self.assertRaises(OSError):
                output.write_all(pair())
            self.assertEqual(list(Path(folder).iterdir()), [Path(folder) / blocked])


class WriteSteps(unittest.TestCase):
    def test_persistent_lookup_failure_leaves_only_the_unidentified_file(self):
        for step in ("temp fstat", "copy fstat", "temp check", "final check"):
            with self.subTest(step=step):
                if os.name == "nt" and step == "copy fstat":
                    self.skipTest("Windows renames the staged file without a copy")
                self.inject("persistent", step)

    def test_interrupt_and_disk_errors(self):
        for event in ("error", "readonly", "signal"):
            for role in ("temp", "copy"):
                with self.subTest(event=event, role=role):
                    if os.name == "nt" and role == "copy":
                        self.skipTest("Windows renames the staged file without a copy")
                    for call in ("open", "fstat", "write", "fsync", "close"):
                        with self.subTest(call=call):
                            self.inject(event, role + " " + call)
            for step in ("temp check", "publish", "temp remove", "final check"):
                with self.subTest(event=event, step=step):
                    if os.name == "nt" and step == "temp remove":
                        self.skipTest("Windows rename consumes the temporary name")
                    self.inject(event, step)

    def inject(self, event, step):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "result"
            reached = False
            role = "temp"
            code = errno.EROFS if event == "readonly" else errno.ENOSPC

            def hit(name):
                nonlocal reached
                if name != step or (reached and event != "persistent"):
                    return
                reached = True
                if event == "signal":
                    signal.raise_signal(signal.SIGINT)
                else:
                    raise OSError(code, os.strerror(code))

            def wrap(name):
                original = getattr(os, name)

                def call(*args):
                    nonlocal role
                    if name == "open":
                        role = "copy" if args[0] == path else "temp"
                    if name == "close":
                        original(*args)
                        hit(role + " close")
                        return None
                    if name == "write" and event != "signal" and step == role + " write":
                        original(args[0], args[1][:1])
                    hit(role + " " + name)
                    return original(*args)

                return call

            operation = "rename" if os.name == "nt" else "link"
            place = getattr(os, operation)
            unlink, lstat = Path.unlink, Path.lstat

            def publish(temp, target):
                hit("publish")
                if step.startswith("copy "):
                    raise PermissionError
                place(temp, target)

            def remove(name, **kwargs):
                if name != path:
                    hit("temp remove")
                unlink(name, **kwargs)

            def check(name):
                hit("final check" if name == path else "temp check")
                return lstat(name)

            with ExitStack() as stack:
                for name in ("open", "fstat", "write", "fsync", "close"):
                    stack.enter_context(patch.object(os, name, wrap(name)))
                stack.enter_context(patch.object(os, operation, publish))
                stack.enter_context(patch.object(Path, "unlink", remove))
                stack.enter_context(patch.object(Path, "lstat", check))
                with self.assertRaises(OSError) as failure:
                    output.write_all([(path, b"complete", output.PRIVATE)])
                self.assertEqual(
                    failure.exception.errno, errno.EINTR if event == "signal" else code
                )
            self.assertTrue(reached)
            left = list(Path(folder).iterdir())
            if event == "persistent" or (event != "signal" and step == "temp remove"):
                self.assertEqual(len(left), 1)
                if step.startswith("temp "):
                    self.assertEqual(left[0].suffix, ".tmp")
                else:
                    self.assertEqual(left[0], path)
                self.assertEqual(
                    left[0].read_bytes(), b"" if step.endswith("fstat") else b"complete"
                )
            else:
                self.assertEqual(left, [])

    def test_short_writes_must_make_progress(self):
        write = os.write
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "result"
            with patch.object(os, "write", return_value=0), self.assertRaises(OSError):
                output.write_all([(path, b"complete", output.PRIVATE)])
            self.assertEqual(list(Path(folder).iterdir()), [])
            with patch.object(os, "write", lambda fd, data: write(fd, data[:1])):
                output.write_all([(path, b"complete", output.PRIVATE)])
            self.assertEqual(path.read_bytes(), b"complete")
