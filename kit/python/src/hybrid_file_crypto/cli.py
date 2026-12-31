# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The command line. It uses only what the package offers to every program."""

import argparse
import os
import stat
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import NoReturn

import hybrid_file_crypto as hfc

from .output import ORDINARY, PRIVATE, check_name, write_all

_READ_LIMIT = hfc.file_limit()
_TEXT_LIMIT = 1 << 20
_SIZE_ADVICE = (
    "The input is over the limit of 256 MiB of plaintext. "
    "For larger files, use the library with a higher limit."
)
_TEXT_ADVICE = "The input is over the limit of 1 MiB. Choose a smaller key or policy file."
_SUITES = ("hybrid-x25519", "hybrid-p384", "pure-1024")


class _CannotUse(Exception):
    """A file on the command line that cannot be read or written."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse repeats what it did not understand, which may be a pasted key.
        if "hfc0." in message:
            message = "give keys as files, not as text"
        super().error(message)


def main(arguments: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = sys.argv[1:] if arguments is None else arguments
    markers = ("secret-decryption.", "secret-signing.", "hfc0.secret-")
    if any(marker in arg for arg in args for marker in markers):
        parser.error(
            "Give a key file name. The key may now be in your shell history, so replace it."
        )
    if list(args) == ["help"]:
        parser.print_help()
        return 0
    _check_options(parser, args)
    options = parser.parse_args(args)
    command: Callable[[argparse.Namespace], None] = options.command
    try:
        command(options)
    except hfc.UnsupportedAlgorithm:
        print(
            "hfc: Use a cryptography build with OpenSSL support for ML-KEM and ML-DSA.",
            file=sys.stderr,
        )
    except hfc.HybridFileError as error:
        message = _SIZE_ADVICE if error.kind == hfc.ErrorKind.TOO_LARGE else str(error)
        print(f"hfc: {error.kind}: {message}", file=sys.stderr)
        # A wrong argument is wrong use, as with the options argparse refuses.
        return 2 if error.kind is hfc.ErrorKind.BAD_ARGUMENT else 1
    except (_CannotUse, hfc.SelfTestError) as error:
        print(f"hfc: {error}", file=sys.stderr)
    else:
        return 0
    return 1


def _check_options(parser: _Parser, args: Sequence[str]) -> None:
    # argparse keeps the last occurrence. Refuse a second key or output
    # before converting paths, since Path("") would become the current folder.
    if "" in args:
        parser.error("Give a nonempty value for each argument.")
    seen = set()
    for arg in args:
        if arg == "--":
            break
        option, equal, value = arg.partition("=")
        if option.startswith("--") and equal and not value:
            parser.error("Give a nonempty value for each option.")
        if option in ("--to", "--trust") or not option.startswith("--"):
            continue
        if option in seen:
            parser.error("Give each option once except --to and --trust.")
        seen.add(option)


def _keygen(options: argparse.Namespace) -> None:
    if not options.out.name:
        raise _CannotUse("give a file name with --out")
    key: hfc.DecryptionKey | hfc.SigningKey
    if options.use == "encryption":
        key = hfc.DecryptionKey.generate(options.suite)
    else:
        key = hfc.SigningKey.generate(options.suite)
    public = options.out.with_name(options.out.name + ".pub")
    _save(
        (options.out, _line(key.secret_text()), PRIVATE),
        (public, _line(key.public.to_text()), ORDINARY),
    )
    print(f"ID {key.public.id.hex()}")


def _id(options: argparse.Namespace) -> None:
    text = _load(options.file, "KEYFILE")
    # This line names the kind. Comments may stand before it.
    line = next((line for line in text.split(b"\n") if line.startswith(b"hfc0.")), b"")
    key: hfc.EncryptionKey | hfc.VerificationKey
    if line.startswith(b"hfc0.secret-"):
        text = _load_secret(options.file, "KEYFILE")
    if line.startswith(b"hfc0.secret-decryption."):
        key = hfc.DecryptionKey.parse(text).public
    elif line.startswith(b"hfc0.secret-signing."):
        key = hfc.SigningKey.parse(text).public
    elif line.startswith(b"hfc0.public-verification."):
        key = hfc.VerificationKey.parse(text)
    else:
        key = hfc.EncryptionKey.parse(text)
    print(key.id.hex())


def _policy(options: argparse.Namespace) -> None:
    try:
        purpose = hfc.Purpose(options.purpose, options.suite, (options.suite,), options.signed)
    except hfc.HybridFileError as error:
        # The policy is being made from options. No policy file was read.
        raise hfc.HybridFileError(hfc.ErrorKind.BAD_ARGUMENT, str(error)) from None
    _save((options.out, hfc.Policy.new(purpose).to_text().encode("ascii"), ORDINARY))


def _seal(options: argparse.Namespace) -> None:
    sealed = hfc.seal(
        _load(options.input, "--in"),
        policy=hfc.Policy.parse(_load(options.policy, "--policy")),
        purpose=options.purpose,
        recipients=[hfc.EncryptionKey.parse(_load(path, "--to")) for path in options.to],
        signing_key=hfc.SigningKey.parse(_load_secret(options.sign, "--sign"))
        if options.sign
        else None,
    )
    _save((options.out, sealed, ORDINARY))


def _open(options: argparse.Namespace) -> None:
    opened = hfc.open(
        _load(options.input, "--in"),
        policy=hfc.Policy.parse(_load(options.policy, "--policy")),
        purpose=options.purpose,
        key=hfc.DecryptionKey.parse(_load_secret(options.key, "--key")),
        trusted_signers=[
            hfc.VerificationKey.parse(_load(path, "--trust")) for path in options.trust
        ],
    )
    _save((options.out, opened.plaintext, PRIVATE))
    if opened.signer:
        print(f"Signed by {opened.signer.id.hex()}")
    else:
        print("Not signed: anyone with the public key can have made it.")


def _inspect(options: argparse.Namespace) -> None:
    header = hfc.inspect(_load(options.file, "FILE"))
    print("Nothing below has been verified. Anyone can write these fields.")
    print(f"suite           {header.suite}")
    print(f"purpose         {header.purpose}")
    print(f"time            {_readable(header.time)}")
    print(f"policy id       {header.policy_id.hex()}")
    print(f"policy version  {header.policy_version}")
    print(f"signer id       {header.signer_id.hex() if header.signer_id else 'not signed'}")
    for recipient in header.recipient_ids:
        print(f"recipient id    {recipient.hex()}")


def _readable(seconds: int) -> str:
    try:
        return f"{seconds} ({datetime.fromtimestamp(seconds, UTC):%Y-%m-%d %H:%M:%S} UTC)"
    except (ValueError, OverflowError, OSError):
        # The format allows times that lie beyond the calendar of Python.
        return str(seconds)


def _load(path: Path, option: str) -> bytes:
    # Messages name the option and not its value, in case a key was pasted there.
    limit = _READ_LIMIT if option in ("--in", "FILE") else _TEXT_LIMIT
    content = BytesIO()
    try:
        check_name(path)
        with path.open("rb", buffering=0) as stream:
            # read(limit) would reserve the full allowance even for a small key.
            while chunk := stream.read(min(65536, limit + 1 - content.tell())):
                if content.tell() + len(chunk) > limit:
                    raise _CannotUse(_TEXT_ADVICE if limit == _TEXT_LIMIT else _SIZE_ADVICE)
                content.write(chunk)
    except (OSError, ValueError) as error:
        raise _CannotUse(f"cannot read the file given with {option}: {_reason(error)}") from None
    return content.getvalue()


def _load_secret(path: Path, option: str) -> bytes:
    text = _load(path, option)
    # The key still works. On some systems the mode says little about who has access.
    mode = path.stat().st_mode
    if os.name == "posix" and stat.S_ISREG(mode) and mode & 0o066:
        print(
            f"hfc: Other users can read or change the secret key given with {option}. "
            "Make the file private with chmod 600.",
            file=sys.stderr,
        )
    return text


def _save(*outputs: tuple[Path, bytes, int]) -> None:
    try:
        write_all(outputs)
    except FileExistsError:
        raise _CannotUse("the output file is there already. Choose another name") from None
    except (OSError, ValueError) as error:
        raise _CannotUse(f"cannot write the output file: {_reason(error)}") from None


def _reason(error: OSError | ValueError) -> str:
    return (isinstance(error, OSError) and error.strerror) or "the name is not usable"


def _line(text: str) -> bytes:
    return text.encode("ascii") + b"\n"


def _parser() -> _Parser:
    parser = _Parser(
        prog="python -m hybrid_file_crypto",
        description="Encrypt and open files. The format is a draft.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=hfc.__version__)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    keygen = _command(commands, "keygen", _keygen, "make a key pair in FILE and FILE.pub")
    keygen.add_argument("use", choices=("encryption", "signing"))
    keygen.add_argument("--suite", required=True, choices=_SUITES)
    _file(keygen, "--out")

    policy = _command(commands, "policy", _policy, "write a policy with one purpose")
    policy.add_argument("--purpose", required=True, metavar="NAME")
    policy.add_argument("--suite", required=True, choices=_SUITES)
    policy.add_argument("--signed", action="store_true", help="require a signature")
    _file(policy, "--out")

    seal = _command(commands, "seal", _seal, "encrypt a file")
    _file(seal, "--policy")
    seal.add_argument("--purpose", required=True, metavar="NAME")
    seal.add_argument("--to", required=True, action="append", type=Path, metavar="PUB")
    seal.add_argument("--sign", type=Path, metavar="KEY")
    _file(seal, "--in", dest="input")
    _file(seal, "--out")

    opening = _command(commands, "open", _open, "check a file and decrypt it")
    _file(opening, "--policy")
    opening.add_argument("--purpose", required=True, metavar="NAME")
    _file(opening, "--key", metavar="KEY")
    opening.add_argument("--trust", action="append", default=[], type=Path, metavar="PUB")
    _file(opening, "--in", dest="input")
    _file(opening, "--out")

    key_id = _command(
        commands, "id", _id, "show the ID of a key file, to compare it with its owner"
    )
    key_id.add_argument("file", type=Path, metavar="KEYFILE")

    inspect = _command(commands, "inspect", _inspect, "show the unverified header of a file")
    inspect.add_argument("file", type=Path, metavar="FILE")
    return parser


def _command(
    commands: "argparse._SubParsersAction[_Parser]",
    name: str,
    run: Callable[[argparse.Namespace], None],
    summary: str,
) -> argparse.ArgumentParser:
    parser = commands.add_parser(name, help=summary, description=summary, allow_abbrev=False)
    parser.set_defaults(command=run)
    return parser


def _file(
    parser: argparse.ArgumentParser, option: str, *, dest: str | None = None, metavar: str = "FILE"
) -> None:
    parser.add_argument(
        option, dest=dest or option.strip("-"), required=True, type=Path, metavar=metavar
    )
