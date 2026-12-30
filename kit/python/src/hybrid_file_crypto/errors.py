# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The one exception callers handle, and the kinds it comes in."""

from collections.abc import Callable
from enum import StrEnum
from functools import wraps
from typing import ParamSpec, TypeVar


class ErrorKind(StrEnum):
    """What went wrong, in the words of the specification."""

    TOO_LARGE = "too-large"
    BAD_FILE = "bad-file"
    NOT_ALLOWED = "not-allowed"
    NO_KEY = "no-key"
    FAILED = "failed"
    BAD_KEY = "bad-key"
    BAD_POLICY = "bad-policy"
    BAD_ARGUMENT = "bad-argument"


class HybridFileError(Exception):
    """A refusal. ``kind`` is for programs, the text is for people."""

    def __init__(self, kind: ErrorKind, message: str) -> None:
        # Both go to args, so that the error survives pickling between processes.
        super().__init__(kind, message)
        self.kind = kind
        self.message = message

    def __str__(self) -> str:
        return self.message


class SelfTestError(RuntimeError):
    """The installed ``cryptography`` package gives wrong ML-DSA answers.

    This says nothing about a file or a key, so it is not a HybridFileError.
    """


def failed() -> HybridFileError:
    """The only way to report a failed check, so that all of them look alike."""
    return HybridFileError(
        ErrorKind.FAILED,
        "The file was changed or damaged, or it was not made correctly. "
        "Ask the sender for a fresh copy.",
    )


_P = ParamSpec("_P")
_T = TypeVar("_T")


def private_arguments(call: Callable[_P, _T]) -> Callable[_P, _T]:
    """Keep sensitive inputs out of ordinary refusal tracebacks.

    Raising from None still keeps the vendor exception and its arguments.
    Report the same kind and message after leaving the exception handler.
    The caller's own frames remain visible to traceback tools.
    """

    @wraps(call)
    def run(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        try:
            return call(*args, **kwargs)
        except HybridFileError as error:
            kind, message = error.kind, error.message
        del args, kwargs
        raise HybridFileError(kind, message)

    return run
