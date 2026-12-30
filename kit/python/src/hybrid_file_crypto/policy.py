# SPDX-License-Identifier: Apache-2.0 OR MIT
"""What a program may write and read, for each purpose (SPEC section 4)."""

import re
from dataclasses import dataclass
from typing import Final, NoReturn, Self

from . import suites
from .common import ID_LENGTH, decode_text, is_number, is_purpose_name
from .errors import ErrorKind, HybridFileError, private_arguments

MAX_TEXT: Final = 65536
MAX_PURPOSES: Final = 256

# How far ahead a writer's clock may be before a file counts as wrong.
_CLOCK_ALLOWANCE: Final = 300

_SUITE_ORDER: Final = tuple(suite.name for suite in suites.SUITES)

# Sixteen digits hold every allowed number. The range is checked afterwards.
_NUMBER = r"[1-9][0-9]{0,15}"
_ID_LINE = re.compile(r"id ([0-9a-f]{64})")
_VERSION_LINE = re.compile(rf"version ({_NUMBER})")
_PURPOSE_LINE = re.compile(
    r"purpose ([a-z0-9._-]+) write=([a-z0-9-]+) read=([a-z0-9,-]+) "
    rf"signed=(yes|no) min-version=({_NUMBER})"
)


@dataclass(frozen=True, slots=True)
class Purpose:
    """One use of files, such as an archive.

    Give read as a tuple in suite order (hybrid-x25519, hybrid-p384, pure-1024).
    Include the write suite. Set signed=True to require a trusted signer.
    """

    name: str
    write: str
    read: tuple[str, ...]
    signed: bool
    min_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not is_purpose_name(self.name):
            _bad("Use 1 to 63 of a-z, 0-9, dot, underscore and hyphen, starting with a-z or 0-9.")
        if not isinstance(self.read, tuple) or not self.read:
            _bad("Give the readable suites of a purpose as a tuple with at least one name.")
        if self.read != tuple(name for name in _SUITE_ORDER if name in self.read):
            _bad("List each readable suite once, by its exact name, in the order of the suites.")
        if self.write not in self.read:
            _bad("Let a purpose read the suite that it writes.")
        if type(self.signed) is not bool:
            _bad("Say with True or False whether files of a purpose are signed.")
        if not is_number(self.min_version):
            _bad("Set the lowest accepted version of a purpose to 1 or more.")


@dataclass(frozen=True, slots=True)
class Claim:
    """What a file says about itself, for the policy to judge."""

    purpose: str
    suite: str
    policy_id: bytes
    policy_version: int
    time: int
    signed: bool


@dataclass(frozen=True, slots=True)
class Policy:
    """Use Policy.new(*purposes) once, then share the policy with your readers.

    Parse saved policy bytes with Policy.parse(). Keep the ID and increase
    version whenever the rules change. A file cannot supply its own policy.
    """

    id: bytes
    version: int
    purposes: tuple[Purpose, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.id, bytes) or len(self.id) != ID_LENGTH:
            _bad("Give the policy an ID of 32 bytes.")
        if not is_number(self.version):
            _bad("Set the policy version to a whole number from 1 to 2^53 - 1.")
        if not isinstance(self.purposes, tuple) or not 1 <= len(self.purposes) <= MAX_PURPOSES:
            _bad("Give the policy 1 to 256 purposes, as a tuple.")
        if not all(isinstance(purpose, Purpose) for purpose in self.purposes):
            _bad("Use Purpose objects for the purposes of a policy.")
        if len({purpose.name for purpose in self.purposes}) != len(self.purposes):
            _bad("Name each purpose of the policy once.")
        if any(purpose.min_version > self.version for purpose in self.purposes):
            _bad("Keep min-version at or below the version of the policy.")

    @classmethod
    def new(cls, *purposes: Purpose) -> Self:
        """Start a policy at version 1 with a fresh random ID."""
        return cls(suites.random_bytes(ID_LENGTH), 1, purposes)

    @classmethod
    @private_arguments
    def parse(cls, text: str | bytes) -> Self:
        """Read a policy document, or raise bad-policy."""
        lines = _lines(text)
        if len(lines) < 4 or lines[0] != "hfc0 policy":
            _bad("Start the policy with the lines hfc0 policy, id, version and a purpose.")
        policy_id = _ID_LINE.fullmatch(lines[1])
        version = _VERSION_LINE.fullmatch(lines[2])
        if policy_id is None or version is None:
            _bad("Write the id as 64 lowercase hex digits and the version as a plain number.")
        return cls(
            bytes.fromhex(policy_id[1]),
            int(version[1]),
            tuple(_purpose(line) for line in lines[3:]),
        )

    def to_text(self) -> str:
        """The policy document, ready to be written to a file."""
        lines = ["hfc0 policy", f"id {self.id.hex()}", f"version {self.version}"]
        lines += (
            f"purpose {purpose.name} write={purpose.write} read={','.join(purpose.read)} "
            f"signed={'yes' if purpose.signed else 'no'} min-version={purpose.min_version}"
            for purpose in self.purposes
        )
        return "\n".join(lines) + "\n"

    def purpose(self, name: str) -> Purpose:
        """Return the named rules or raise HybridFileError with kind not-allowed."""
        for purpose in self.purposes:
            if purpose.name == name:
                return purpose
        _refuse("The policy has no such purpose. Check its name or add it to the policy.")

    def leaves_unsigned(self, name: str) -> bool:
        """True if the policy has this purpose and wants no signature for it."""
        return any(purpose.name == name and not purpose.signed for purpose in self.purposes)

    def check(self, wanted: str, claim: Claim, now: int) -> None:
        """Raise not-allowed unless a file may be read here for this purpose."""
        purpose = self.purpose(wanted)
        if claim.purpose != wanted:
            _refuse("Choose a file made for the purpose your application expects.")
        if claim.policy_id != self.id:
            _refuse("Choose a file made under your application's policy.")
        if claim.suite not in purpose.read:
            _refuse("The policy does not let this purpose read the suite of the file.")
        if claim.policy_version < purpose.min_version:
            _refuse("The file was made under a policy version that is no longer accepted.")
        if claim.policy_version > self.version:
            _refuse("The file was made under a later version of the policy. Update the policy.")
        if claim.time > now + _CLOCK_ALLOWANCE:
            _refuse("The file carries a time in the future. Check the clocks of both computers.")
        if claim.signed != purpose.signed:
            _refuse("The policy says whether files are signed, and this file does not match.")


def _lines(text: str | bytes) -> list[str]:
    try:
        decoded = decode_text(text, MAX_TEXT)
    except ValueError:
        decoded = None
    if decoded is None or "\r" in decoded:
        _bad("Save the policy as UTF-8 text of at most 65536 bytes with LF line ends.")
    return [line for line in decoded.split("\n") if line and not line.startswith("#")]


def _purpose(line: str) -> Purpose:
    match = _PURPOSE_LINE.fullmatch(line)
    if match is None:
        _bad("Write each purpose line with all its fields in order and one space between them.")
    name, write, read, signed, min_version = match.groups()
    return Purpose(name, write, tuple(read.split(",")), signed == "yes", int(min_version))


def _bad(message: str) -> NoReturn:
    raise HybridFileError(ErrorKind.BAD_POLICY, message)


def _refuse(message: str) -> NoReturn:
    raise HybridFileError(ErrorKind.NOT_ALLOWED, message)
