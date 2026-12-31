// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Writes new files: private, complete before they get their name, and never
//! over a file that exists.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;

use crate::files::check_new;
use crate::{Failure, Result};

const PIECE: usize = 1 << 20;
const MODE: u32 = 0o600;

pub struct Output<'a> {
    path: &'a Path,
    data: &'a [u8],
}

impl<'a> Output<'a> {
    pub fn new(path: &'a Path, data: &'a [u8]) -> Self {
        Self { path, data }
    }
}

/// Writes all outputs or none. If it cannot remove a file after an error, it
/// says so.
pub fn write_outputs(outputs: &[Output<'_>]) -> Result<()> {
    for output in outputs {
        check_new(output.path)?;
    }
    static STOP: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    listen(&STOP, &DONE).map_err(|err| Failure::Operation(err.to_string()))?;
    let result = write_with(&System(&STOP), outputs);
    DONE.store(true, Ordering::SeqCst);
    result.map_err(|problems| Failure::Operation(problems.to_string()))
}

/// From here on a signal only asks the program to stop, so that it can remove
/// its files first. Once `done` is set, a signal ends the program as usual.
fn listen(stop: &'static AtomicBool, done: &'static AtomicBool) -> io::Result<()> {
    for signal in [SIGINT, SIGTERM] {
        flag::register_conditional_default(signal, done)?;
        flag::register(signal, stop)?;
    }
    Ok(())
}

/// Everything that went wrong, the reason first and then what the cleaning up
/// ran into.
#[derive(Debug)]
struct Problems(Vec<(String, io::Error)>);

impl Problems {
    fn at(path: &Path, err: io::Error) -> Self {
        Self(vec![(path.display().to_string(), err)])
    }
}

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<_> = self
            .0
            .iter()
            .map(|(place, err)| format!("{place}: {err}"))
            .collect();
        f.write_str(&parts.join("\n"))
    }
}

type Step<T> = std::result::Result<T, Problems>;

/// Tells one file from another that got its name in the meantime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity(u128);

#[derive(Clone, Copy)]
struct Status {
    identity: Identity,
    /// Nothing where the system has no such mode.
    mode: Option<u32>,
}

#[cfg(unix)]
impl Status {
    fn of(info: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            identity: Identity(u128::from(info.dev()) << 64 | u128::from(info.ino())),
            mode: Some(info.mode() & 0o777),
        }
    }

    fn of_file(file: &File) -> io::Result<Self> {
        Ok(Self::of(&file.metadata()?))
    }

    fn of_name(path: &Path) -> io::Result<Self> {
        Ok(Self::of(&fs::symlink_metadata(path)?))
    }
}

/// The time of creation would not do here: Windows gives a new file the time of
/// the one that had its name a moment ago.
#[cfg(windows)]
impl Status {
    fn of_file(file: &File) -> io::Result<Self> {
        let info = winapi_util::file::information(file)?;
        let volume = u128::from(info.volume_serial_number());
        Ok(Self {
            identity: Identity(volume << 64 | u128::from(info.file_index())),
            mode: None,
        })
    }

    fn of_name(path: &Path) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS opens a folder too, and
        // FILE_FLAG_OPEN_REPARSE_POINT a link itself and not its target.
        const FLAGS: u32 = 0x0200_0000 | 0x0020_0000;
        // No access is asked for, so a file in use by others can be looked at.
        let mut options = OpenOptions::new();
        options.access_mode(0).custom_flags(FLAGS);
        Self::of_file(&options.open(path)?)
    }
}

/// The calls that touch the disk, so that a test can let each of them fail.
trait Disk {
    type File: Write;
    /// Creates a file that did not exist.
    fn create(&self, path: &Path, temporary: bool) -> io::Result<Self::File>;
    fn status(&self, file: &Self::File) -> io::Result<Status>;
    fn sync(&self, file: &Self::File) -> io::Result<()>;
    /// Gives a file a second name, unless that name is taken.
    fn link(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Looks at the name itself and not at the target of a link.
    fn look(&self, path: &Path) -> io::Result<Status>;
    fn remove(&self, path: &Path) -> io::Result<()>;
    /// Whether a signal asked the program to stop.
    fn stopped(&self) -> bool;
}

struct System<'a>(&'a AtomicBool);

impl Disk for System<'_> {
    type File = File;

    fn create(&self, path: &Path, _temporary: bool) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, MODE);
        options.open(path)
    }

    fn status(&self, file: &File) -> io::Result<Status> {
        Status::of_file(file)
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::hard_link(from, to)
    }

    fn look(&self, path: &Path) -> io::Result<Status> {
        Status::of_name(path)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn go_on(disk: &impl Disk) -> io::Result<()> {
    if disk.stopped() {
        return Err(io::Error::other("Writing was interrupted."));
    }
    Ok(())
}

/// A file that this program made. Its name can change hands while we write the
/// other half of a pair, so it keeps the identity from the open handle.
struct Placed {
    path: PathBuf,
    identity: Option<Identity>,
}

impl Placed {
    fn check(&self, disk: &impl Disk) -> io::Result<()> {
        let now = disk.look(&self.path)?.identity;
        if self.identity == Some(now) {
            Ok(())
        } else {
            Err(io::Error::other(
                "The output changed while it was being written. Check the folder.",
            ))
        }
    }

    /// Removes the file, unless the name belongs to another file by now.
    fn discard(&self, disk: &impl Disk) -> io::Result<()> {
        match self.check(disk) {
            Ok(()) => disk.remove(&self.path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
}

fn write_with(disk: &impl Disk, outputs: &[Output<'_>]) -> Step<()> {
    let mut placed = Vec::new();
    let written = outputs
        .iter()
        .try_for_each(|output| publish(disk, output, &mut placed))
        .and_then(|()| {
            placed.iter().try_for_each(|file| {
                file.check(disk)
                    .and_then(|()| go_on(disk))
                    .map_err(|err| Problems::at(&file.path, err))
            })
        });
    written.map_err(|problems| {
        placed
            .iter()
            .fold(problems, |all, file| clean(disk, all, file))
    })
}

/// Removes a file after an error, and adds what went wrong with that.
fn clean(disk: &impl Disk, mut problems: Problems, file: &Placed) -> Problems {
    if let Err(err) = file.discard(disk) {
        problems.0.extend(Problems::at(&file.path, err).0);
    }
    problems
}

/// Writes one output. A file under its final name goes to `placed` even if it
/// is not complete, so that the caller can remove it.
fn publish(disk: &impl Disk, output: &Output<'_>, placed: &mut Vec<Placed>) -> Step<()> {
    go_on(disk).map_err(|err| Problems::at(output.path, err))?;
    let (path, file) = create_temporary(disk, output.path)?;
    let mut staged = Placed {
        path,
        identity: None,
    };
    let result = fill(disk, output, file, &mut staged)
        .and_then(|()| {
            staged
                .check(disk)
                .and_then(|()| go_on(disk))
                .map_err(|err| Problems::at(&staged.path, err))
        })
        .and_then(|()| place(disk, output, &staged, placed));
    match result {
        Err(problems) => Err(clean(disk, problems, &staged)),
        Ok(()) => staged
            .discard(disk)
            .map_err(|err| Problems::at(&staged.path, err)),
    }
}

fn create_temporary<D: Disk>(disk: &D, output: &Path) -> Step<(PathBuf, D::File)> {
    // The name is only a guess at a free one, so it needs no strong source.
    // Creating the file fails if the guess is wrong.
    let mut tries = 0;
    loop {
        let name = format!(".hfc-{:016x}", RandomState::new().build_hasher().finish());
        let path = output.with_file_name(name);
        match disk.create(&path, true) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && tries < 100 => tries += 1,
            Err(err) => return Err(Problems::at(&path, err)),
        }
    }
}

fn place(
    disk: &impl Disk,
    output: &Output<'_>,
    staged: &Placed,
    placed: &mut Vec<Placed>,
) -> Step<()> {
    // A hard link publishes complete content in one step and fails if the name
    // is already taken.
    let err = match disk.link(&staged.path, output.path) {
        Ok(()) => {
            placed.push(Placed {
                path: output.path.to_owned(),
                identity: staged.identity,
            });
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            return Err(Problems::at(output.path, err));
        }
        Err(err) => err,
    };
    if !has_no_links(&err) {
        let place = format!(
            "Cannot create a hard link for the output {}",
            output.path.display()
        );
        return Err(Problems(vec![(place, err)]));
    }
    // A plain rename could replace a competing file. On a volume without links
    // the final name must be visible while this copy is in progress.
    let file = go_on(disk)
        .and_then(|()| disk.create(output.path, false))
        .map_err(|err| Problems::at(output.path, err))?;
    let mut copy = Placed {
        path: output.path.to_owned(),
        identity: None,
    };
    let result = fill(disk, output, file, &mut copy);
    placed.push(copy);
    result
}

/// Whether the error means that the volume has no hard links.
fn has_no_links(err: &io::Error) -> bool {
    use io::ErrorKind::{PermissionDenied, Unsupported};
    // ENOTSUP, which the standard library does not name on this system.
    let apple = cfg!(target_vendor = "apple") && err.raw_os_error() == Some(45);
    // ERROR_INVALID_FUNCTION and ERROR_NOT_SUPPORTED, on FAT.
    let windows = cfg!(windows) && matches!(err.raw_os_error(), Some(1 | 50));
    matches!(err.kind(), PermissionDenied | Unsupported) || apple || windows
}

fn fill<D: Disk>(
    disk: &D,
    output: &Output<'_>,
    mut file: D::File,
    placed: &mut Placed,
) -> Step<()> {
    let mut write = || {
        let status = disk.status(&file);
        // One more try, for the cleaning up only. Nothing is written without
        // the check of the mode.
        let again = || disk.status(&file).ok();
        placed.identity = status
            .as_ref()
            .ok()
            .copied()
            .or_else(again)
            .map(|status| status.identity);
        if status?.mode.is_some_and(|mode| mode != MODE) {
            return Err(io::Error::other(
                "Choose a folder where files can be created with mode 0600.",
            ));
        }
        for piece in output.data.chunks(PIECE) {
            go_on(disk)?;
            file.write_all(piece)?;
        }
        disk.sync(&file)
    };
    write().map_err(|err| Problems::at(output.path, err))
}

#[cfg(test)]
mod tests;
