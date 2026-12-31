// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reads files and checks their names.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use hybrid_file_crypto::{Error, Zeroizing};

use crate::{Failure, Result, Terminal};

/// More than any key file or policy needs.
const MAX_TEXT: u64 = 1 << 20;

/// Every file can hold a secret, so its content is overwritten after use.
pub type Content = Zeroizing<Vec<u8>>;

/// Windows can open a console or a printer even when the name has a folder and
/// an extension.
pub fn check_name(path: &Path) -> Result<()> {
    if cfg!(windows) && !is_ordinary_on_windows(&path.to_string_lossy()) {
        return Err(Failure::Operation(
            "Choose an ordinary file name instead of a Windows device name.".to_owned(),
        ));
    }
    Ok(())
}

/// Looks at the text of the name, so that it can be tested on every system.
fn is_ordinary_on_windows(path: &str) -> bool {
    let path = path.replace('\\', "/");
    if path.starts_with("//./") {
        return false;
    }
    let path = path.strip_prefix("//?/").unwrap_or(&path);
    let without_drive = path
        .strip_prefix(|c: char| c.is_ascii_alphabetic())
        .and_then(|rest| rest.strip_prefix(':'));
    without_drive.unwrap_or(path).split('/').all(|part| {
        // A colon names a second stream inside a file.
        !part.contains(':') && !is_device(part)
    })
}

fn is_device(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part);
    let stem = stem.trim_end_matches(' ').to_uppercase();
    let number = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    let mut digits = number.unwrap_or_default().chars();
    let numbered =
        matches!((digits.next(), digits.next()), (Some(d), None) if "123456789¹²³".contains(d));
    numbered || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
}

/// Reads a file, or gives nothing if it is longer than the limit. It stops
/// there, so that a wrong path to a huge file does not fill the memory.
fn read(path: &Path, limit: u64) -> Result<Option<Content>> {
    check_name(path)?;
    let content = File::open(path).and_then(|file| {
        // Room for one byte more than the file has. Growing the buffer would
        // leave a part of a secret behind.
        let size = file.metadata()?.len().min(limit) + 1;
        let mut content = Zeroizing::new(Vec::new());
        content.try_reserve_exact(usize::try_from(size).unwrap_or(usize::MAX))?;
        file.take(limit + 1).read_to_end(&mut content)?;
        Ok(content)
    });
    let content = content.map_err(|err| failed(path, &err))?;
    let fits = u64::try_from(content.len()).is_ok_and(|size| size <= limit);
    Ok(fits.then_some(content))
}

/// Reads the input of `seal`, `open` or `inspect`.
pub fn read_input(path: &Path, limit: u64) -> Result<Content> {
    read(path, limit)?.ok_or_else(|| {
        Failure::Operation(
            "The input is over the limit of 256 MiB of plaintext. \
             For larger files, use the library with a higher limit."
                .to_owned(),
        )
    })
}

/// Reads a key file or a policy.
pub fn read_text(path: &Path) -> Result<Content> {
    read(path, MAX_TEXT)?.ok_or_else(|| {
        Failure::Operation(
            "The input is over the limit of 1 MiB. Choose a smaller key or policy file.".to_owned(),
        )
    })
}

/// Reads a text file and parses it, and names the file in an error.
pub fn load<T>(path: &Path, parse: fn(Content) -> std::result::Result<T, Error>) -> Result<T> {
    parse(read_text(path)?).map_err(|err| named(path, err.message()))
}

pub fn load_all<T>(
    paths: &[PathBuf],
    parse: fn(Content) -> std::result::Result<T, Error>,
) -> Result<Vec<T>> {
    paths.iter().map(|path| load(path, parse)).collect()
}

/// Says when others can read or change a secret key. The key still works,
/// because on some systems the mode says little about who has access.
pub fn warn_readable(path: &Path, which: &str, terminal: &mut Terminal<'_>) {
    if others_have_access(path) {
        // The warning is no reason to stop, and neither is a lost one.
        let _ = writeln!(
            terminal.err,
            "hfc: Other users can read or change {which}. \
             Make the file private with chmod 600."
        );
    }
}

#[cfg(unix)]
fn others_have_access(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|info| info.is_file() && info.permissions().mode() & 0o066 != 0)
}

#[cfg(not(unix))]
fn others_have_access(_: &Path) -> bool {
    false
}

/// Fails early if the output exists, before any long work.
pub fn check_new(path: &Path) -> Result<()> {
    check_name(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => Err(Failure::Operation(format!(
            "{} exists already. Choose another name.",
            path.display()
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(failed(path, &err)),
    }
}

fn failed(path: &Path, err: &io::Error) -> Failure {
    named(path, &err.to_string())
}

fn named(path: &Path, message: &str) -> Failure {
    Failure::Operation(format!("{}: {message}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Json;

    #[test]
    fn windows_names() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/windows-names.json");
        let cases = Json::parse(&fs::read_to_string(path).unwrap());
        for (group, ordinary) in [("refuse", false), ("allow", true)] {
            let names = cases.field(group).list();
            assert!(names.len() > 5);
            for name in names {
                let name = name.text();
                assert_eq!(is_ordinary_on_windows(name), ordinary, "{name}");
            }
        }
        assert!(include_str!("files.rs").contains(cases.field("message").text()));
    }

    #[test]
    fn a_file_over_the_limit_is_not_read() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let size = fs::metadata(&path).unwrap().len();
        assert_eq!(
            read(&path, size).ok().flatten().unwrap().len(),
            usize::try_from(size).unwrap()
        );
        assert!(read(&path, size - 1).ok().unwrap().is_none());
    }
}
