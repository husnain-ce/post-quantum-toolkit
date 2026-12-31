// SPDX-License-Identifier: Apache-2.0 OR MIT

#![forbid(unsafe_code)]
// Input must never be able to stop the program.
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

//! Command hfc makes keys and policies, shows key IDs, and seals, opens and
//! inspects files. It uses the public library and nothing else.

mod commands;
mod files;
mod options;
mod output;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use hybrid_file_crypto::{Error, ErrorKind};

const USAGE: &str = "\
Use:
  hfc keygen encryption|signing --suite NAME --out FILE
  hfc policy --purpose NAME --suite NAME [--signed] --out FILE
  hfc seal --policy FILE --purpose NAME --to PUB [--to PUB ...] [--sign KEY] --in FILE --out FILE
  hfc open --policy FILE --purpose NAME --key KEY [--trust PUB ...] --in FILE --out FILE
  hfc id FILE
  hfc inspect FILE
  hfc --version

Suites: hybrid-x25519 (the usual choice), hybrid-p384, pure-1024.
KEY and PUB are files made by keygen. No command overwrites a file.
";

/// Why a command stopped.
#[derive(Debug)]
enum Failure {
    /// The user asked for help instead.
    Help,
    /// The command line itself is wrong.
    Use(String),
    /// The command was right, and something else went wrong.
    Operation(String),
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        match err.kind() {
            ErrorKind::BadArgument => Self::Use(err.message().to_owned()),
            ErrorKind::TooLarge => Self::Operation(
                "The input is over the limit of 256 MiB of plaintext. \
                 For larger files, use the library with a higher limit."
                    .to_owned(),
            ),
            _ => Self::Operation(err.message().to_owned()),
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// Where a command writes what it has to say.
struct Terminal<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut terminal = Terminal {
        out: &mut io::stdout(),
        err: &mut io::stderr(),
    };
    ExitCode::from(run(&args, &mut terminal))
}

/// Returns 0 after success, 2 if the command line was wrong and 1 after any
/// other error.
fn run(args: &[OsString], terminal: &mut Terminal<'_>) -> u8 {
    // Messages about options and files can repeat an argument, so look for a
    // secret before anything else.
    let (message, code) = if args.iter().any(holds_a_secret) {
        let message = "Give a key file name. The key may now be in your shell history, \
                       so replace it.";
        (format!("hfc: {message}\n"), 2)
    } else {
        match commands::run(args, terminal) {
            Ok(()) => return 0,
            Err(Failure::Help) => {
                return u8::from(terminal.out.write_all(USAGE.as_bytes()).is_err());
            }
            Err(Failure::Use(message)) => (format!("hfc: {message}\n"), 2),
            Err(Failure::Operation(message)) => (format!("hfc: {message}\n"), 1),
        }
    };
    // If this fails there is nobody left to tell. The exit code says it too.
    let _ = terminal.err.write_all(message.as_bytes());
    code
}

fn holds_a_secret(arg: &OsString) -> bool {
    let text = arg.to_string_lossy();
    ["secret-decryption.", "secret-signing.", "hfc0.secret-"]
        .iter()
        .any(|part| text.contains(part))
}

#[cfg(test)]
#[path = "../../tests/support/json.rs"]
#[allow(dead_code)]
mod json;
