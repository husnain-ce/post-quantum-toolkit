// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Lets every step of writing fail, one at a time, and looks at what is left.

use std::cell::Cell;
use std::rc::Rc;

use super::*;

const ENOSPC: i32 = 28;
const EPERM: i32 = 1;
/// EIO, or ERROR_CRC.
const UNREADABLE: i32 = if cfg!(windows) { 23 } else { 5 };

/// Nobody stops this one.
static NEVER: AtomicBool = AtomicBool::new(false);
static SYSTEM: System<'_> = System(&NEVER);

/// An empty folder that goes away with the value.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let name = format!("hfc-test-{:x}", RandomState::new().build_hasher().finish());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.join(name)).unwrap()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The real disk with one step that fails.
struct Broken<'a> {
    step: &'static str,
    /// Whether the step fails every time or only once.
    always: bool,
    fired: Rc<Cell<bool>>,
    output: &'a Path,
}

struct BrokenFile {
    file: File,
    write_fails: bool,
    sync_fails: bool,
    role: &'static str,
}

impl Broken<'_> {
    fn hit(&self, step: &str) -> io::Result<()> {
        if step != self.step || self.fired.get() && !self.always {
            return Ok(());
        }
        self.fired.set(true);
        Err(io::Error::from_raw_os_error(ENOSPC))
    }
}

impl Write for BrokenFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.write_fails {
            self.file.write_all(&data[..1])?;
            return Err(io::Error::from_raw_os_error(ENOSPC));
        }
        self.file.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Disk for Broken<'_> {
    type File = BrokenFile;

    fn create(&self, path: &Path, temporary: bool) -> io::Result<BrokenFile> {
        let role = if temporary { "temp" } else { "copy" };
        self.hit(&format!("{role} open"))?;
        Ok(BrokenFile {
            file: SYSTEM.create(path, temporary)?,
            write_fails: self.hit(&format!("{role} write")).is_err(),
            sync_fails: self.hit(&format!("{role} sync")).is_err(),
            role,
        })
    }

    fn status(&self, file: &BrokenFile) -> io::Result<Status> {
        self.hit(&format!("{} stat", file.role))?;
        SYSTEM.status(&file.file)
    }

    fn sync(&self, file: &BrokenFile) -> io::Result<()> {
        SYSTEM.sync(&file.file)?;
        if file.sync_fails {
            return Err(io::Error::from_raw_os_error(ENOSPC));
        }
        Ok(())
    }

    fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.hit("link")?;
        if self.step.starts_with("copy") {
            return Err(io::Error::from_raw_os_error(EPERM));
        }
        SYSTEM.link(from, to)
    }

    fn look(&self, path: &Path) -> io::Result<Status> {
        let step = if path == self.output {
            "final check"
        } else {
            "temp check"
        };
        self.hit(step)?;
        SYSTEM.look(path)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        if path != self.output {
            self.hit("temp remove")?;
        }
        SYSTEM.remove(path)
    }

    fn stopped(&self) -> bool {
        false
    }
}

#[test]
fn every_failed_step_cleans_up() {
    let steps = [
        "temp open",
        "temp stat",
        "temp write",
        "temp sync",
        "temp check",
        "link",
        "copy open",
        "copy stat",
        "copy write",
        "copy sync",
        "temp remove",
        "final check",
    ];
    for step in steps {
        for always in [false, true] {
            let folder = Folder::new();
            let output = folder.join("out");
            let fired = Rc::new(Cell::new(false));
            let disk = Broken {
                step,
                always,
                fired: fired.clone(),
                output: &output,
            };
            let problems = write_with(&disk, &[Output::new(&output, b"complete")]).unwrap_err();
            assert!(fired.get(), "{step} did not run");
            assert_eq!(problems.0[0].1.raw_os_error(), Some(ENOSPC), "{step}");

            // A file stays only if the disk gave no way to identify or remove
            // it, and then the user hears about it.
            let stays = step == "temp remove"
                || always && (step.ends_with("stat") || step.ends_with("check"));
            let left = folder.names();
            if !stays {
                assert!(left.is_empty(), "{step} left {left:?}");
                continue;
            }
            assert_eq!(left.len(), 1, "{step} left {left:?}");
            assert_eq!(
                left[0].starts_with(".hfc-"),
                step.starts_with("temp"),
                "{step}"
            );
            let named = |(place, _): &(String, io::Error)| place.ends_with(&left[0]);
            assert!(problems.0.iter().any(named), "{step}: {problems}");
        }
    }
}

/// A disk whose links do what a test wants.
struct Links<F>(F);

impl<F: Fn(&Path, &Path) -> io::Result<()>> Disk for Links<F> {
    type File = File;

    fn create(&self, path: &Path, temporary: bool) -> io::Result<File> {
        SYSTEM.create(path, temporary)
    }
    fn status(&self, file: &File) -> io::Result<Status> {
        SYSTEM.status(file)
    }
    fn sync(&self, file: &File) -> io::Result<()> {
        SYSTEM.sync(file)
    }
    fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
        (self.0)(from, to)
    }
    fn look(&self, path: &Path) -> io::Result<Status> {
        SYSTEM.look(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        SYSTEM.remove(path)
    }
    fn stopped(&self) -> bool {
        false
    }
}

/// The system calls themselves decide which of these errors arrives, so take
/// the numbers of this system.
#[test]
#[cfg(unix)]
fn a_volume_without_links_gets_a_copy() {
    let mut errors = vec![
        io::Error::from_raw_os_error(EPERM),
        io::Error::from_raw_os_error(13),
        io::ErrorKind::Unsupported.into(),
    ];
    if cfg!(target_vendor = "apple") {
        errors.extend([45, 78, 102].map(io::Error::from_raw_os_error));
    }
    if cfg!(target_os = "linux") {
        errors.extend([38, 95].map(io::Error::from_raw_os_error));
    }
    for err in errors {
        let folder = Folder::new();
        let output = folder.join("out");
        let links = Links(|_: &Path, _: &Path| match err.raw_os_error() {
            Some(code) => Err(io::Error::from_raw_os_error(code)),
            None => Err(err.kind().into()),
        });
        let long = "x".repeat(PIECE + 1);
        write_with(&links, &[Output::new(&output, long.as_bytes())]).unwrap();
        assert_eq!(folder.names(), ["out"], "{err}");
        assert!(folder.read("out") == long);
        assert_eq!(SYSTEM.look(&output).unwrap().mode, Some(MODE));
    }
}

#[test]
fn another_link_error_is_not_hidden() {
    let folder = Folder::new();
    let output = folder.join("out");
    let links = Links(|_: &Path, _: &Path| Err(io::Error::from_raw_os_error(UNREADABLE)));
    let problems = write_with(&links, &[Output::new(&output, b"")]).unwrap_err();
    assert_eq!(problems.0[0].1.raw_os_error(), Some(UNREADABLE));
    assert!(problems.to_string().contains("hard link"));
    assert!(folder.names().is_empty());
}

/// Somebody else takes the name just before we do.
#[test]
fn a_competing_file_stays() {
    for copy in [false, true] {
        let folder = Folder::new();
        let output = folder.join("out");
        let links = Links(|from: &Path, to: &Path| {
            fs::write(to, "theirs")?;
            if copy {
                return Err(io::Error::from_raw_os_error(EPERM));
            }
            SYSTEM.link(from, to)
        });
        let problems = write_with(&links, &[Output::new(&output, b"ours")]).unwrap_err();
        assert_eq!(problems.0[0].1.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(folder.names(), ["out"]);
        assert_eq!(folder.read("out"), "theirs");
    }
}

/// Removing the first half of a pair must not remove a file that somebody put
/// in its place.
#[test]
fn rollback_keeps_a_replacement() {
    let folder = Folder::new();
    let (key, public) = (folder.join("key"), folder.join("key.pub"));
    let links = Links(|from: &Path, to: &Path| {
        if to == key {
            return SYSTEM.link(from, to);
        }
        fs::rename(&key, folder.join("moved"))?;
        fs::write(&key, "replacement")?;
        Err(io::Error::from_raw_os_error(ENOSPC))
    });
    let outputs = [Output::new(&key, b"one"), Output::new(&public, b"two")];
    let problems = write_with(&links, &outputs).unwrap_err();
    assert_eq!(problems.0[0].1.raw_os_error(), Some(ENOSPC));
    assert_eq!(folder.names(), ["key", "moved"]);
    assert_eq!(folder.read("key"), "replacement");
}

#[test]
fn rollback_removes_the_first_half() {
    let folder = Folder::new();
    let (key, public) = (folder.join("key"), folder.join("key.pub"));
    let links = Links(|from: &Path, to: &Path| {
        if to == public {
            return Err(io::Error::from_raw_os_error(ENOSPC));
        }
        SYSTEM.link(from, to)
    });
    let outputs = [Output::new(&key, b"one"), Output::new(&public, b"two")];
    write_with(&links, &outputs).unwrap_err();
    assert!(folder.names().is_empty());
}

#[test]
fn a_replaced_output_is_no_success() {
    let folder = Folder::new();
    let output = folder.join("out");
    let links = Links(|from: &Path, to: &Path| {
        SYSTEM.link(from, to)?;
        fs::remove_file(to)?;
        fs::write(to, "replacement")
    });
    let problems = write_with(&links, &[Output::new(&output, b"ours")]).unwrap_err();
    assert!(problems.to_string().contains("The output changed"));
    assert_eq!(folder.names(), ["out"]);
    assert_eq!(folder.read("out"), "replacement");
}

/// Asks for a stop at the given call and counts what is created after it.
struct Stopping {
    at: &'static str,
    copy: bool,
    stop: &'static AtomicBool,
    how: fn(&AtomicBool),
    late: Cell<usize>,
}

impl Stopping {
    fn reached(&self, call: &str) {
        if call == self.at {
            (self.how)(self.stop);
        }
    }
}

impl Disk for Stopping {
    type File = File;

    fn create(&self, path: &Path, temporary: bool) -> io::Result<File> {
        if self.stopped() {
            self.late.set(self.late.get() + 1);
        }
        let file = SYSTEM.create(path, temporary)?;
        self.reached(if temporary { "create" } else { "copy" });
        Ok(file)
    }
    fn status(&self, file: &File) -> io::Result<Status> {
        SYSTEM.status(file)
    }
    fn sync(&self, file: &File) -> io::Result<()> {
        // Everything was written, although a stop came first.
        assert!(!self.stopped(), "wrote on after a stop at {}", self.at);
        self.reached("sync");
        SYSTEM.sync(file)
    }
    fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
        assert!(!self.stopped(), "linked after a stop at {}", self.at);
        self.reached("link");
        if self.copy {
            return Err(io::Error::from_raw_os_error(EPERM));
        }
        SYSTEM.link(from, to)
    }
    fn look(&self, path: &Path) -> io::Result<Status> {
        SYSTEM.look(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        let temporary = path.extension().is_none();
        SYSTEM.remove(path)?;
        if temporary {
            self.reached("last");
        }
        Ok(())
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }
}

fn stop_at(at: &'static str, copy: bool, stop: &'static AtomicBool, how: fn(&AtomicBool)) {
    stop.store(false, Ordering::SeqCst);
    let folder = Folder::new();
    let (key, public) = (folder.join("key"), folder.join("key.pub"));
    let disk = Stopping {
        at,
        copy,
        stop,
        how,
        late: Cell::new(0),
    };
    let pair = [Output::new(&key, b"one"), Output::new(&public, b"two")];
    let outputs = if at == "last" { &pair[..1] } else { &pair[..] };
    let problems = write_with(&disk, outputs).unwrap_err();
    assert!(problems.to_string().contains("interrupted"), "{problems}");
    assert_eq!(disk.late.get(), 0, "created a file after a stop at {at}");
    assert!(folder.names().is_empty(), "{at} left {:?}", folder.names());
}

#[test]
fn a_stop_at_any_step_cleans_up() {
    static STOP: AtomicBool = AtomicBool::new(false);
    for (at, copy) in [
        ("create", false),
        ("sync", false),
        ("link", false),
        ("link", true),
        ("copy", true),
        ("last", false),
    ] {
        stop_at(at, copy, &STOP, |stop| stop.store(true, Ordering::SeqCst));
    }
}

#[test]
fn a_signal_asks_for_a_stop() {
    static STOP: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    listen(&STOP, &DONE).unwrap();
    // The handler runs before raise returns.
    stop_at("link", false, &STOP, |_| {
        signal_hook::low_level::raise(SIGINT).unwrap();
    });
    stop_at("link", false, &STOP, |_| {
        signal_hook::low_level::raise(SIGTERM).unwrap();
    });
}

/// Stops this process, or fails the disk, at one chosen write.
/// interop/write_cuts.py starts the test in a fresh folder for each cut.
#[cfg(unix)]
mod cut {
    use super::*;

    struct Cut {
        at: usize,
        when: String,
        copy: bool,
        files: Cell<usize>,
    }

    struct CutFile<'a> {
        file: File,
        /// Nothing for a file that is written without a cut.
        when: Option<&'a str>,
    }

    fn failure(when: &str) -> Option<io::Error> {
        match when {
            "ENOSPC" => Some(io::Error::from_raw_os_error(ENOSPC)),
            "EROFS" => Some(io::Error::from_raw_os_error(30)),
            _ => None,
        }
    }

    /// There is no call for this in the standard library, so ask the shell.
    fn kill_this_process() -> ! {
        let id = std::process::id().to_string();
        let _ = std::process::Command::new("/bin/kill")
            .args(["-KILL", &id])
            .status();
        std::thread::sleep(std::time::Duration::from_secs(10));
        panic!("still here");
    }

    impl Write for CutFile<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let Some(when) = self.when.filter(|when| *when != "sync") else {
                return self.file.write(data);
            };
            let failure = failure(when);
            let data = if when == "prefix" || failure.is_some() {
                &data[..1]
            } else {
                data
            };
            self.file.write_all(data)?;
            Err(failure.unwrap_or_else(|| kill_this_process()))
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    impl<'a> Disk for &'a Cut {
        type File = CutFile<'a>;

        fn create(&self, path: &Path, temporary: bool) -> io::Result<CutFile<'a>> {
            let file = SYSTEM.create(path, temporary)?;
            self.files.set(self.files.get() + 1);
            let when = (self.files.get() == self.at).then_some(self.when.as_str());
            Ok(CutFile { file, when })
        }
        fn status(&self, file: &CutFile<'a>) -> io::Result<Status> {
            SYSTEM.status(&file.file)
        }
        fn sync(&self, file: &CutFile<'a>) -> io::Result<()> {
            SYSTEM.sync(&file.file)?;
            if file.when == Some("sync") {
                kill_this_process();
            }
            Ok(())
        }
        fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
            if self.copy {
                return Err(io::Error::from_raw_os_error(EPERM));
            }
            SYSTEM.link(from, to)
        }
        fn look(&self, path: &Path) -> io::Result<Status> {
            SYSTEM.look(path)
        }
        fn remove(&self, path: &Path) -> io::Result<()> {
            SYSTEM.remove(path)
        }
        fn stopped(&self) -> bool {
            false
        }
    }

    #[test]
    #[ignore = "only for interop/write_cuts.py"]
    fn write_cut_child() {
        let set = |name| std::env::var(name).unwrap();
        let cut = Cut {
            at: set("HFC_CUT_AT").parse().unwrap(),
            when: set("HFC_CUT_WHEN"),
            copy: set("HFC_PLACEMENT") == "copy",
            files: Cell::new(0),
        };
        let outputs = [
            Output::new(Path::new("key"), b"first"),
            Output::new(Path::new("key.pub"), b"second"),
        ];
        let problems = write_with(&&cut, &outputs).unwrap_err();
        let want = failure(&cut.when).expect("missed the cut");
        assert_eq!(problems.0[0].1.raw_os_error(), want.raw_os_error());
    }
}
