# SPDX-License-Identifier: Apache-2.0 OR MIT
"""One signed batch number can commit at most one row.

One bounded file takes linear time and space to open. Inserting into a
ledger of n batches takes O(log n) time with the SQLite primary key.
"""

import os
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import mkstemp

import hybrid_file_crypto as hfc

ACTIONS = {
    hfc.ErrorKind.BAD_FILE: "Request an intact file.",
    hfc.ErrorKind.FAILED: "Quarantine the file and contact the sender.",
    hfc.ErrorKind.TOO_LARGE: "Reject this delivery and check the size.",
    hfc.ErrorKind.NOT_ALLOWED: "Check the sender and policy with their owners.",
    hfc.ErrorKind.NO_KEY: "Ask the sender to confirm the recipient.",
    hfc.ErrorKind.BAD_KEY: "Restore the locally configured keys.",
    hfc.ErrorKind.BAD_POLICY: "Restore the policy from its owner.",
    hfc.ErrorKind.BAD_ARGUMENT: "Check the signing rule and reader configuration.",
}


def ledger() -> sqlite3.Connection:
    # Silently creating an empty database here would enable old deliveries again.
    return sqlite3.connect("file:ledger.db?mode=rw", uri=True)


def initialize() -> None:
    # Publish only a closed database with a schema. If initialization
    # stops early, retrying cannot replace an existing replay history.
    fd, path = mkstemp(prefix=".init-", dir=".")
    try:
        os.close(fd)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "CREATE TABLE payroll (batch INTEGER PRIMARY KEY, cents INTEGER NOT NULL)"
            )
        os.link(path, "ledger.db")
    finally:
        os.unlink(path)


def accept(data: bytes) -> None:
    opened = hfc.open(
        data,
        purpose="payroll",
        policy=hfc.Policy.parse(Path("policy").read_bytes()),
        key=hfc.DecryptionKey.parse(Path("decrypt").read_bytes()),
        trusted_signers=[hfc.VerificationKey.parse(Path("sign.pub").read_bytes())],
        max_plaintext=38,
    )
    match = re.fullmatch(rb"([1-9][0-9]{0,17}) ([1-9][0-9]{0,17})\n", opened.plaintext)
    if match is None:
        sys.exit("invalid Check the signed batch number and total cents.")
    batch, cents = map(int, match.groups())

    # The record itself is the replay marker. Two processes cannot both win.
    with closing(ledger()) as db, db:
        inserted = db.execute(
            "INSERT INTO payroll(batch, cents) VALUES (?, ?) ON CONFLICT(batch) DO NOTHING",
            (batch, cents),
        ).rowcount
    if inserted != 1:
        sys.exit("replay This batch number was already accepted.")


def main() -> None:
    try:
        if sys.argv[1:] == ["--init-ledger"]:
            initialize()
            return
        if len(sys.argv) != 1:
            sys.exit("Usage: receive.py < file.hfc")
        # One signer and one recipient fit comfortably in 16 KiB.
        limit = 16 * 1024
        data = sys.stdin.buffer.read(limit + 1)
        if len(data) > limit:
            sys.exit("too-large Reject this delivery and check the size.")
        accept(data)
    except hfc.HybridFileError as error:
        sys.exit(f"{error.kind} {ACTIONS[error.kind]}")
    except hfc.SelfTestError:
        sys.exit("runtime Stop processing and check the cryptography installation.")
    except (OSError, sqlite3.Error):
        sys.exit("storage Check local files and the ledger before retrying.")
    print("accepted")


if __name__ == "__main__":
    main()
