// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The commands themselves.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use hybrid_file_crypto::{
    DEFAULT_MAX_PLAINTEXT, DecryptionKey, EncryptionKey, Error, Id, OpenOptions, Policy,
    SealOptions, SigningKey, VerificationKey, Zeroizing, file_limit,
};

use crate::files::{Content, check_new, load, load_all, read_input, read_text, warn_readable};
use crate::options::{Count, Options, is_help, one_file};
use crate::output::{Output, write_outputs};
use crate::{Failure, Result, Terminal, USAGE};

pub fn run(args: &[OsString], terminal: &mut Terminal<'_>) -> Result<()> {
    let Some((name, rest)) = args.split_first() else {
        return Err(no_command());
    };
    match name.to_str() {
        Some("keygen") => keygen(rest, terminal),
        Some("policy") => policy(rest),
        Some("seal") => seal(rest, terminal),
        Some("open") => open(rest, terminal),
        Some("inspect") => inspect(rest, terminal),
        Some("id") => id(rest, terminal),
        Some("help") if rest.is_empty() => Err(Failure::Help),
        Some("--version") if rest.is_empty() => {
            writeln!(terminal.out, "{}", env!("CARGO_PKG_VERSION")).map_err(lost_answer)
        }
        _ if is_help(name) && rest.is_empty() => Err(Failure::Help),
        _ => Err(no_command()),
    }
}

fn no_command() -> Failure {
    Failure::Use(format!("Give one of these commands.\n{USAGE}"))
}

fn keygen(args: &[OsString], terminal: &mut Terminal<'_>) -> Result<()> {
    let which = || {
        let message = "Say which key: hfc keygen encryption, or hfc keygen signing.";
        Failure::Use(message.to_owned())
    };
    let (kind, rest) = args.split_first().ok_or_else(which)?;
    if is_help(kind) {
        return Err(Failure::Help);
    }
    let options = Options::parse(&[("suite", Count::Once), ("out", Count::Once)], rest)?;
    let suite = options.needed_text("suite")?;
    let (secret, public, id) = match kind.to_str() {
        Some("encryption") => {
            let key = DecryptionKey::generate(&suite)?;
            let public = key.public();
            (key.secret_text(), public.to_string(), public.id())
        }
        Some("signing") => {
            let key = SigningKey::generate(&suite)?;
            let public = key.public();
            (key.secret_text(), public.to_string(), public.id())
        }
        _ => return Err(which()),
    };
    let out = options.needed_path("out")?;
    let mut public_out = out.clone().into_os_string();
    public_out.push(".pub");
    let public_out = PathBuf::from(public_out);
    check_new(&public_out)?;
    write_outputs(&[
        Output::new(&out, &line(&secret)),
        Output::new(&public_out, &line(&public)),
    ])?;
    // The keys are in place. A lost message must not look like a failure.
    let _ = writeln!(
        terminal.out,
        "{} is secret. Give away only {}.\nid {id}",
        out.display(),
        public_out.display()
    );
    Ok(())
}

/// Adds the end of the line in a buffer of the right size, so that no part of a
/// secret is left behind.
fn line(text: &str) -> Zeroizing<Vec<u8>> {
    let mut line = Zeroizing::new(Vec::with_capacity(text.len() + 1));
    line.extend_from_slice(text.as_bytes());
    line.push(b'\n');
    line
}

fn policy(args: &[OsString]) -> Result<()> {
    let options = Options::parse(
        &[
            ("purpose", Count::Once),
            ("suite", Count::Once),
            ("signed", Count::Switch),
            ("out", Count::Once),
        ],
        args,
    )?;
    let policy = Policy::new(
        &options.needed_text("purpose")?,
        &options.needed_text("suite")?,
        options.is_given("signed"),
    )?;
    let out = options.needed_path("out")?;
    write_outputs(&[Output::new(&out, policy.to_string().as_bytes())])
}

fn seal(args: &[OsString], terminal: &mut Terminal<'_>) -> Result<()> {
    let options = Options::parse(
        &[
            ("policy", Count::Once),
            ("purpose", Count::Once),
            ("to", Count::OnceOrMore),
            ("sign", Count::AtMostOnce),
            ("in", Count::Once),
            ("out", Count::Once),
        ],
        args,
    )?;
    let out = options.needed_path("out")?;
    check_new(&out)?;
    let policy = load(&options.needed_path("policy")?, Policy::parse)?;
    let recipients = load_all(&options.paths("to"), EncryptionKey::parse)?;
    let signing_key = match options.path("sign") {
        None => None,
        Some(path) => {
            let key = load(&path, SigningKey::parse)?;
            warn_readable(&path, "the secret key given with --sign", terminal);
            Some(key)
        }
    };
    let plaintext = read_input(&options.needed_path("in")?, DEFAULT_MAX_PLAINTEXT)?;
    let file = hybrid_file_crypto::seal(
        &*plaintext,
        &SealOptions {
            recipients: &recipients.iter().collect::<Vec<_>>(),
            signing_key: signing_key.as_ref(),
            ..SealOptions::new(&policy, &options.needed_text("purpose")?)
        },
    )?;
    write_outputs(&[Output::new(&out, &file)])
}

fn open(args: &[OsString], terminal: &mut Terminal<'_>) -> Result<()> {
    let options = Options::parse(
        &[
            ("policy", Count::Once),
            ("purpose", Count::Once),
            ("key", Count::Once),
            ("trust", Count::Any),
            ("in", Count::Once),
            ("out", Count::Once),
        ],
        args,
    )?;
    let out = options.needed_path("out")?;
    check_new(&out)?;
    let policy = load(&options.needed_path("policy")?, Policy::parse)?;
    let key_path = options.needed_path("key")?;
    let key = load(&key_path, DecryptionKey::parse)?;
    warn_readable(&key_path, "the secret key given with --key", terminal);
    let trusted = load_all(&options.paths("trust"), VerificationKey::parse)?;
    let file = read_input(&options.needed_path("in")?, file_limit(None)?)?;
    let opened = hybrid_file_crypto::open(
        &*file,
        &OpenOptions {
            trusted_signers: &trusted.iter().collect::<Vec<_>>(),
            ..OpenOptions::new(&policy, &options.needed_text("purpose")?, &key)
        },
    )?;
    let plaintext = Zeroizing::new(opened.plaintext);
    write_outputs(&[Output::new(&out, &plaintext)])?;
    let answer = match opened.header.signer_id {
        Some(id) => format!("Signed by {id}"),
        None => "Not signed: anyone with the public key can have made it.".to_owned(),
    };
    // As in keygen, the file is in place.
    let _ = writeln!(terminal.out, "{answer}");
    Ok(())
}

fn inspect(args: &[OsString], terminal: &mut Terminal<'_>) -> Result<()> {
    let path = one_file(args, "Give one file: hfc inspect FILE.")?;
    let header = hybrid_file_crypto::inspect(&*read_input(&path, file_limit(None)?)?)?;
    let signer = header
        .signer_id
        .map_or_else(|| "none".to_owned(), |id| id.to_string());
    let mut text = format!(
        "Not verified. Anybody could have written these fields.\n\
         suite {}\npurpose {}\ntime {}\npolicy {}\npolicy-version {}\nsigner {signer}\n",
        header.suite,
        header.purpose,
        utc(header.time),
        header.policy_id,
        header.policy_version,
    );
    for id in header.recipient_ids {
        text += &format!("recipient {id}\n");
    }
    terminal.out.write_all(text.as_bytes()).map_err(lost_answer)
}

/// Prints the ID of a key and nothing else, so that a script can use it.
fn id(args: &[OsString], terminal: &mut Terminal<'_>) -> Result<()> {
    let path = one_file(args, "Give one key file: hfc id FILE.")?;
    let (id, secret) = key_id(&path)?;
    if secret {
        warn_readable(&path, "this secret key", terminal);
    }
    writeln!(terminal.out, "{id}").map_err(lost_answer)
}

/// Also says whether the file holds a secret key.
fn key_id(path: &Path) -> Result<(Id, bool)> {
    type Parser = fn(Content) -> std::result::Result<Id, Error>;
    const KINDS: [(&str, bool, Parser); 4] = [
        ("hfc0.public-encryption.", false, |text| {
            EncryptionKey::parse(text).map(|key| key.id())
        }),
        ("hfc0.public-verification.", false, |text| {
            VerificationKey::parse(text).map(|key| key.id())
        }),
        ("hfc0.secret-decryption.", true, |text| {
            DecryptionKey::parse(text).map(|key| key.public().id())
        }),
        ("hfc0.secret-signing.", true, |text| {
            SigningKey::parse(text).map(|key| key.public().id())
        }),
    ];
    let text = read_text(path)?;
    // The start of a line only chooses the parser, which then checks the whole
    // file.
    let kind = text.split(|byte| *byte == b'\n').find_map(|line| {
        KINDS
            .iter()
            .find(|kind| line.starts_with(kind.0.as_bytes()))
    });
    let name = path.display();
    let Some((_, secret, parse)) = kind else {
        return Err(Failure::Operation(format!(
            "{name}: The file holds no key of this format."
        )));
    };
    match parse(text) {
        Ok(id) => Ok((id, *secret)),
        Err(err) => Err(Failure::Operation(format!("{name}: {}", err.message()))),
    }
}

fn lost_answer(err: io::Error) -> Failure {
    Failure::Operation(format!("Cannot print the answer: {err}"))
}

/// Writes seconds since 1970 as a date and a time, in the form of RFC 3339. A
/// year above 9999 simply gets more digits.
fn utc(seconds: u64) -> String {
    const DAYS_IN_400_YEARS: u64 = 146_097;
    let (days, second) = (seconds / 86400, seconds % 86400);
    // Count from 1 March of the year 0, so that a leap day ends a year.
    let days = days + 719_468;
    let (eras, day) = (days / DAYS_IN_400_YEARS, days % DAYS_IN_400_YEARS);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    // March is 0. Five months in a row always have 153 days.
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next_year) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    let year = 400 * eras + year + next_year;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

#[cfg(test)]
mod tests {
    use super::utc;

    #[test]
    fn dates() {
        for (seconds, want) in [
            (1, "1970-01-01T00:00:01Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_800_000_000, "2027-01-15T08:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
            (9_007_199_254_740_991, "285428751-11-12T07:36:31Z"),
        ] {
            assert_eq!(utc(seconds), want);
        }
    }
}
