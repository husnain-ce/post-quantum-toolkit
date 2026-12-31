// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The command as a user runs it.

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use hybrid_file_crypto::{DecryptionKey, Policy, SUITE_NAMES, SealOptions, SigningKey, seal};
use support::json::Json;
use support::{hex, vector_file};

/// An empty folder that goes away with the value. Commands run inside it.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let mut name = [0; 8];
        getrandom::fill(&mut name).unwrap();
        let path = std::env::temp_dir().join(format!("hfc-test-{}", hex(&name)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.join(name), data).unwrap();
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn output(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hfc"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    /// Runs the words of one line and returns the exit code with both outputs.
    fn run(&self, line: &str) -> (i32, String, String) {
        let done = self.output(&line.split(' ').collect::<Vec<_>>());
        (
            done.status.code().unwrap(),
            String::from_utf8(done.stdout).unwrap(),
            String::from_utf8(done.stderr).unwrap(),
        )
    }

    /// Runs a command that has to work without a word on standard error.
    fn must(&self, line: &str) -> String {
        let (code, out, err) = self.run(line);
        assert_eq!((code, err.as_str()), (0, ""), "{line}");
        out
    }

    /// Runs a command that has to fail and returns what it says.
    fn fails(&self, want: i32, line: &str) -> String {
        let (code, out, err) = self.run(line);
        assert_eq!((code, out.as_str()), (want, ""), "{line}: {err}");
        assert!(err.starts_with("hfc: "), "{line}: {err}");
        err
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn shared_cases() {
    let cases = vector_file("command-cases.json");
    let cases = cases.list();
    assert!(cases.len() >= 21);
    for case in cases {
        let folder = Folder::new();
        let args: Vec<_> = case.field("args").list().iter().map(Json::text).collect();
        let done = folder.output(&args);
        let want = i32::try_from(case.field("exit").number()).unwrap();
        assert_eq!(done.status.code(), Some(want), "{args:?}");
        assert_eq!(done.stdout.is_empty(), want != 0, "{args:?}");
        assert_eq!(done.stderr.is_empty(), want == 0, "{args:?}");
        assert!(folder.names().is_empty(), "{args:?}");
    }
}

#[test]
fn from_keys_to_plaintext() {
    for suite in SUITE_NAMES {
        let folder = Folder::new();
        let said = folder.must(&format!("keygen encryption --suite {suite} --out bob"));
        assert!(said.starts_with("bob is secret. Give away only bob.pub.\nid "));
        folder.must(&format!("keygen encryption --suite={suite} --out=eve"));
        folder.must(&format!("keygen signing --suite {suite} --out ann"));
        assert_eq!(
            folder.must(&format!(
                "policy --purpose a --suite {suite} --signed --out p"
            )),
            ""
        );
        folder.write("in", "the minutes");
        let common = "--policy p --purpose a";
        assert_eq!(
            folder.must(&format!(
                "seal {common} --to bob.pub --to eve.pub --sign ann --in in --out f"
            )),
            ""
        );
        for key in ["bob", "eve"] {
            let line = format!("open {common} --key {key} --trust ann.pub --in f --out {key}.txt");
            let said = format!("Signed by {}", folder.must("id ann.pub"));
            assert_eq!(folder.must(&line), said);
            assert_eq!(
                fs::read(folder.join(&format!("{key}.txt"))).unwrap(),
                b"the minutes"
            );
        }
        let names = [
            "ann", "ann.pub", "bob", "bob.pub", "bob.txt", "eve", "eve.pub", "eve.txt",
        ];
        assert_eq!(folder.names(), [&names[..], &["f", "in", "p"]].concat());
        only_the_owner_can_read(&folder, &["ann", "ann.pub", "bob.txt", "f", "p"]);

        let shown = folder.must("inspect f");
        let id = |name: &str| folder.must(&format!("id {name}"));
        assert!(shown.starts_with("Not verified. "));
        assert!(shown.contains(&format!("\nsuite {suite}\npurpose a\ntime 2")));
        assert!(shown.contains(&format!("\npolicy-version 1\nsigner {}", id("ann.pub"))));
        assert!(shown.contains(&format!("recipient {}", id("eve"))));

        // Everything that can go wrong with a file that is not for us.
        let open = |rest: &str| folder.fails(1, &format!("open {common} --in f --out x {rest}"));
        assert!(open("--key bob").contains("trusted signers"));
        assert!(open("--key bob --trust bob.pub").contains("bob.pub: The key is of another kind"));
        assert!(open("--key ann --trust ann.pub").contains("ann: The key is of another kind"));
        assert!(open("--key bob.pub --trust ann.pub").contains("Needed here: secret-decryption."));
        folder.must(&format!("keygen encryption --suite {suite} --out other"));
        assert!(open("--key other --trust ann.pub").contains("not made for this key"));
        let mut file = fs::read(folder.join("f")).unwrap();
        *file.last_mut().unwrap() ^= 1;
        folder.write("f", file);
        assert!(open("--key bob --trust ann.pub").contains("could not be verified"));
        assert!(!folder.join("x").exists());
    }
}

#[cfg(unix)]
fn only_the_owner_can_read(folder: &Folder, names: &[&str]) {
    use std::os::unix::fs::PermissionsExt;
    for name in names {
        let mode = fs::metadata(folder.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}

#[cfg(not(unix))]
fn only_the_owner_can_read(_: &Folder, _: &[&str]) {}

#[test]
fn an_unsigned_file_is_named_as_such() {
    let folder = Folder::new();
    folder.must("keygen encryption --suite pure-1024 --out bob");
    folder.must("policy --purpose a --suite pure-1024 --out p");
    folder.write("in", "the minutes");
    folder.must("seal --policy p --purpose a --to bob.pub --in in --out f");
    assert_eq!(
        folder.must("open --policy p --purpose a --key bob --in f --out x"),
        "Not signed: anyone with the public key can have made it.\n"
    );
}

#[test]
fn an_id_is_one_line() {
    for suite in SUITE_NAMES {
        let folder = Folder::new();
        for kind in ["encryption", "signing"] {
            let said = folder.must(&format!("keygen {kind} --suite {suite} --out {kind}"));
            let id = said.lines().last().unwrap().strip_prefix("id ").unwrap();
            assert!(id.len() == 64 && id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
            for name in [kind.to_owned(), format!("{kind}.pub")] {
                assert_eq!(folder.must(&format!("id {name}")), format!("{id}\n"));
            }
            // A key with comments and the other form of line end is still one.
            let key = fs::read_to_string(folder.join(kind)).unwrap();
            folder.write("commented", format!("# mine\r\n\r\n{}\r\n", key.trim_end()));
            make_private(&folder.join("commented"));
            assert_eq!(folder.must("id commented"), format!("{id}\n"));

            for (name, text) in [
                ("cut", key[..key.len() - 2].to_owned()),
                ("two", key.repeat(2)),
                ("other", key.replace("hfc0.", "hfc1.")),
                ("empty", String::new()),
                ("policy", "hfc0 policy\n".to_owned()),
            ] {
                folder.write(name, text);
                let said = folder.fails(1, &format!("id {name}"));
                assert!(said.starts_with(&format!("hfc: {name}: ")), "{said}");
                let secret = key.rsplit('.').next().unwrap();
                assert!(!said.contains(&secret[..12]), "{said}");
            }
        }
    }
    let folder = Folder::new();
    for wrong in ["id", "id ", "id a b", "id --to a", "id a -h", "id -- a b"] {
        folder.fails(2, wrong);
    }
    assert!(folder.must("id --help").starts_with("Use:"));
    assert!(folder.fails(1, "id missing").contains("missing: "));
    folder.write("huge", vec![b'#'; (1 << 20) + 1]);
    assert!(folder.fails(1, "id huge").contains("1 MiB"));
}

#[cfg(unix)]
fn make_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(not(unix))]
fn make_private(_: &Path) {}

#[test]
#[cfg(unix)]
fn a_secret_key_that_others_can_read_gives_a_warning() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new();
    folder.must("keygen encryption --suite pure-1024 --out bob");
    folder.must("keygen signing --suite pure-1024 --out ann");
    folder.must("policy --purpose a --suite pure-1024 --signed --out p");
    folder.write("in", "x");
    let common = "--policy p --purpose a";
    let lines = [
        (
            "ann",
            format!("seal {common} --to bob.pub --sign ann --in in --out f"),
            "--sign",
        ),
        (
            "bob",
            format!("open {common} --key bob --trust ann.pub --in f --out x"),
            "--key",
        ),
        ("bob", "id bob".to_owned(), "this secret key"),
    ];
    for (key, line, which) in lines {
        for mode in [0o640, 0o602, 0o600] {
            fs::set_permissions(folder.join(key), fs::Permissions::from_mode(mode)).unwrap();
            let (code, _, err) = folder.run(&line);
            assert_eq!(code, 0, "{err}");
            assert_eq!(
                err.contains("chmod 600") && err.contains(which),
                mode != 0o600,
                "{err}"
            );
            for made in ["f", "x"] {
                if line.ends_with(&format!("--out {made}")) && mode != 0o600 {
                    fs::remove_file(folder.join(made)).unwrap();
                }
            }
        }
    }
    // Anybody may read a public key.
    fs::set_permissions(folder.join("bob.pub"), fs::Permissions::from_mode(0o644)).unwrap();
    folder.must("id bob.pub");
}

#[test]
fn no_command_replaces_a_file() {
    let folder = Folder::new();
    folder.must("keygen encryption --suite hybrid-x25519 --out key");
    folder.must("policy --purpose a --suite hybrid-x25519 --out p");
    folder.write("in", "x");
    folder.must("seal --policy p --purpose a --to key.pub --in in --out f");
    folder.write("taken", "mine");
    folder.write("half.pub", "mine");
    let before = folder.names();
    for line in [
        "keygen signing --suite hybrid-x25519 --out taken",
        "keygen signing --suite hybrid-x25519 --out half",
        "policy --purpose a --suite hybrid-x25519 --out taken",
        "seal --policy p --purpose a --to key.pub --in in --out taken",
        "open --policy p --purpose a --key key --in f --out taken",
    ] {
        assert!(folder.fails(1, line).contains("exists already"));
    }
    assert_eq!(folder.names(), before);
    for name in ["taken", "half.pub"] {
        assert_eq!(fs::read(folder.join(name)).unwrap(), b"mine");
    }
}

/// A link that leads nowhere is a name that is taken too.
#[test]
#[cfg(unix)]
fn an_output_does_not_follow_a_link() {
    let folder = Folder::new();
    std::os::unix::fs::symlink("elsewhere", folder.join("out")).unwrap();
    folder.fails(1, "policy --purpose a --suite pure-1024 --out out");
    assert_eq!(folder.names(), ["out"]);
}

#[test]
fn a_secret_on_the_command_line_is_not_repeated() {
    let folder = Folder::new();
    let key = DecryptionKey::generate(SUITE_NAMES[0])
        .unwrap()
        .secret_text();
    let signing = SigningKey::generate(SUITE_NAMES[0]).unwrap().secret_text();
    let attached = format!("--key={}", *key);
    for args in [
        vec!["open", "--key", &key],
        vec!["open", &attached],
        vec!["id", &signing],
        vec![&*key],
    ] {
        let done = folder.output(&args);
        assert_eq!(done.status.code(), Some(2));
        let said = String::from_utf8([done.stdout, done.stderr].concat()).unwrap();
        assert!(said.contains("shell history"), "{said}");
        assert!(!said.contains("hybrid-x25519"), "{said}");
    }
}

#[test]
fn wrong_use() {
    let folder = Folder::new();
    for (line, says) in [
        ("keygen", "Say which key"),
        ("keygen both --suite pure-1024 --out x", "Say which key"),
        (
            "keygen encryption --suite rsa --out x",
            "There is no such suite",
        ),
        ("keygen encryption --out x", "--suite is missing"),
        (
            "policy --purpose a --suite pure-1024 --out",
            "--out needs a value",
        ),
        (
            "policy --purpose a --suite --out x",
            "--suite needs a value",
        ),
        (
            "policy --purpose a --suite pure-1024 --out x y",
            "an argument too many",
        ),
        (
            "policy --purpose a --suite pure-1024 --out x --signed=yes",
            "takes no value",
        ),
        (
            "policy --purpose a --suite pure-1024 --out x --sign",
            "no option --sign",
        ),
        ("policy -purpose a", "no option -purpose"),
        ("inspect", "hfc inspect FILE"),
        ("inspect a b", "hfc inspect FILE"),
        ("--version now", "Use:"),
        ("help me", "Use:"),
        ("census", "Use:"),
    ] {
        let said = folder.fails(2, line);
        assert!(said.contains(says), "{line}: {said}");
    }
    assert_eq!(folder.output(&[]).status.code(), Some(2));
    // A name that starts with a dash is possible after an equals sign.
    folder.must("policy --purpose a --suite pure-1024 --out=-x");
    assert_eq!(folder.names(), ["-x"]);
}

#[test]
fn the_version_is_the_one_of_the_other_libraries() {
    let folder = Folder::new();
    let version = folder.must("--version");
    let kit = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (file, line) in [
        (
            "python/pyproject.toml",
            format!("version = \"{}\"", version.trim()),
        ),
        (
            "typescript/package.json",
            format!("\"version\": \"{}\"", version.trim()),
        ),
    ] {
        assert!(
            fs::read_to_string(kit.join(file)).unwrap().contains(&line),
            "{file}"
        );
    }
}

/// The time in a file is printed as a date, also where a year has nine digits.
#[test]
fn inspect_shows_the_time_as_a_date() {
    let folder = Folder::new();
    let policy = Policy::new("a", SUITE_NAMES[0], false).unwrap();
    let key = DecryptionKey::generate(SUITE_NAMES[0]).unwrap();
    let options = SealOptions {
        recipients: &[key.public()],
        now: Some(1_800_000_000),
        ..SealOptions::new(&policy, "a")
    };
    let mut file = seal("x", &options).unwrap();
    folder.write("f", &file);
    let shown = folder.must("inspect f");
    assert!(shown.contains("\ntime 2027-01-15T08:00:00Z\n"));
    assert!(shown.contains(&format!("\npolicy {}\n", policy.id())));
    assert!(shown.contains("\nsigner none\n"));
    let time = 6 + 32 + 8;
    file[time..time + 8].copy_from_slice(&((1_u64 << 53) - 1).to_be_bytes());
    folder.write("f", &file);
    assert!(
        folder
            .must("inspect f")
            .contains("\ntime 285428751-11-12T07:36:31Z\n")
    );
    folder.write("f", "HFC");
    folder.fails(1, "inspect f");
}

/// The empty file is sparse, so that this needs no disk space.
#[test]
fn inputs_over_the_limit_are_refused() {
    let folder = Folder::new();
    folder.must("keygen encryption --suite hybrid-x25519 --out key");
    folder.must("policy --purpose a --suite hybrid-x25519 --out p");
    let huge = fs::File::create(folder.join("huge")).unwrap();
    huge.set_len((256 << 20) + 1).unwrap();
    let said = folder.fails(
        1,
        "seal --policy p --purpose a --to key.pub --in huge --out f",
    );
    assert!(said.contains("256 MiB"));
    let limit = hybrid_file_crypto::file_limit(None).unwrap();
    huge.set_len(limit + 1).unwrap();
    for line in [
        "open --policy p --purpose a --key key --in huge --out f",
        "inspect huge",
    ] {
        assert!(folder.fails(1, line).contains("256 MiB"));
    }
    huge.set_len(limit).unwrap();
    assert!(folder.fails(1, "inspect huge").contains("not an HFC file"));
}
