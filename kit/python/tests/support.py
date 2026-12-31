# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Keys, policies and shortcuts that several tests share."""

import contextlib
import functools
import io
import tempfile
import tracemalloc
import unittest
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import hybrid_file_crypto as hfc
from hybrid_file_crypto import (
    DecryptionKey,
    ErrorKind,
    HybridFileError,
    Policy,
    Purpose,
    SigningKey,
    cli,
)

SUITES = ("hybrid-x25519", "hybrid-p384", "pure-1024")
NOW = 1_800_000_000


@functools.cache
def decryption_keys(suite: str, count: int = 1) -> tuple[DecryptionKey, ...]:
    return tuple(DecryptionKey.generate(suite) for _ in range(count))


@functools.cache
def signing_key(suite: str) -> SigningKey:
    return SigningKey.generate(suite)


@functools.cache
def policy() -> Policy:
    """One policy with a signed and an unsigned purpose for every suite."""
    return Policy.new(
        *(
            Purpose(f"{suite}.{'signed' if signed else 'plain'}", suite, (suite,), signed)
            for suite in SUITES
            for signed in (False, True)
        )
    )


@dataclass(frozen=True)
class Setting:
    """Everything needed to write and read files in one suite."""

    suite: str
    signed: bool

    @property
    def purpose(self) -> str:
        return f"{self.suite}.{'signed' if self.signed else 'plain'}"

    @property
    def first_enc(self) -> int:
        """Where the first encapsulation starts in a file of this setting."""
        return 3 + 1 + 2 + 32 + 8 + 8 + 1 + len(self.purpose) + 1 + 32 * self.signed + 2 + 32

    def seal(self, plaintext: hfc.api.Data, recipients: Sequence[DecryptionKey] = ()) -> bytes:
        chosen = recipients or decryption_keys(self.suite)
        return hfc.seal(
            plaintext,
            policy=policy(),
            purpose=self.purpose,
            recipients=[key.public for key in chosen],
            signing_key=signing_key(self.suite) if self.signed else None,
            now=NOW,
        )

    def open(self, file: hfc.api.Data, key: DecryptionKey | None = None) -> hfc.OpenedFile:
        return hfc.open(
            file,
            policy=policy(),
            purpose=self.purpose,
            key=key or decryption_keys(self.suite)[0],
            trusted_signers=[signing_key(self.suite).public] if self.signed else [],
            now=NOW,
        )


SETTINGS = tuple(Setting(suite, signed) for suite in SUITES for signed in (False, True))


class KitTestCase(unittest.TestCase):
    @contextmanager
    def allocates_less_than(self, limit: int) -> Iterator[None]:
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            before = tracemalloc.get_traced_memory()[1]
            yield
            self.assertLess(tracemalloc.get_traced_memory()[1] - before, limit)
        finally:
            if not tracing:
                tracemalloc.stop()

    def assert_kind(self, kind: ErrorKind | str, call: Callable[[], object]) -> HybridFileError:
        with self.assertRaises(HybridFileError) as caught:
            call()
        self.assertEqual(caught.exception.kind, kind)
        return caught.exception


class CommandTestCase(KitTestCase):
    """Runs the command in its own folder and keeps what it printed."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.printed = ""

    def path(self, name: str) -> str:
        return str(self.folder / name)

    def run_command(self, *arguments: str) -> int:
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            try:
                code = cli.main(arguments)
            except SystemExit as stop:
                code = int(stop.code or 0)
        self.printed = text.getvalue()
        return code

    def succeed(self, *arguments: str) -> None:
        self.assertEqual(self.run_command(*arguments), 0, self.printed)

    def prepare(self, suite: str, signed: bool = True) -> None:
        self.succeed("keygen", "encryption", "--suite", suite, "--out", self.path("bob"))
        self.succeed("keygen", "signing", "--suite", suite, "--out", self.path("ann"))
        options = ["--purpose", "archive", "--suite", suite, "--out", self.path("policy")]
        self.succeed("policy", *options, *(["--signed"] if signed else []))
        (self.folder / "plain").write_bytes(b"hello\r\n\0")

    def seal(self, out: str = "sealed", *more: str) -> list[str]:
        return [
            "seal", "--policy", self.path("policy"), "--purpose", "archive",
            "--to", self.path("bob.pub"), "--in", self.path("plain"), "--out", self.path(out),
            *more,
        ]  # fmt: skip

    def open(self, out: str = "opened", *more: str) -> list[str]:
        return [
            "open", "--policy", self.path("policy"), "--purpose", "archive",
            "--key", self.path("bob"), "--in", self.path("sealed"), "--out", self.path(out),
            *more,
        ]  # fmt: skip
