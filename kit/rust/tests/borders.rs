// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The borders between the modules, as docs/architecture.md describes them.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MODULES: [&str; 7] = [
    "api", "envelope", "format", "keys", "policy", "rules", "suites",
];

/// What each module may use of the others.
const ALLOWED: [(&str, &[&str]); 7] = [
    ("rules", &[]),
    ("format", &["rules"]),
    ("suites", &["rules"]),
    ("keys", &["rules", "suites"]),
    ("policy", &["rules", "suites"]),
    ("envelope", &["format", "keys", "policy", "rules", "suites"]),
    ("api", &["envelope", "keys", "policy", "rules", "suites"]),
];

/// These hold bytes and compute nothing.
const NOT_CRYPTOGRAPHY: [&str; 2] = ["base64ct", "zeroize"];

/// Tells the command about Ctrl-C while it writes. The library takes no signals.
const SIGNALS: &str = "signal_hook";

/// Tells the command one file from another on Windows.
const FILE_NUMBERS: &str = "winapi_util";

fn source(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(path)
}

fn rust_files(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|name| name == "rs") {
            out.push(path);
        }
    }
}

/// The code of a module without its comments and without its unit tests.
fn code(module: &str) -> String {
    let mut files = Vec::new();
    for path in [source(module), source(&format!("{module}.rs"))] {
        if path.is_dir() {
            rust_files(&path, &mut files);
        } else if path.is_file() {
            files.push(path);
        }
    }
    files.retain(|path| !path.ends_with("tests.rs"));
    assert!(!files.is_empty(), "no code for {module}");
    let lines = files
        .iter()
        .flat_map(|path| {
            let text = fs::read_to_string(path).unwrap();
            text.lines().map(str::to_owned).collect::<Vec<_>>()
        })
        .filter(|line| !line.trim_start().starts_with("//"));
    lines.collect::<Vec<_>>().join("\n")
}

/// The crates in Cargo.toml, as code names them.
fn dependencies() -> Vec<String> {
    let manifest = include_str!("../Cargo.toml");
    let names = |heading: &str| {
        let (_, rest) = manifest.split_once(heading).unwrap();
        rest.lines()
            .take_while(|line| !line.is_empty())
            .map(|line| line.split_once(" = ").unwrap().0.replace('-', "_"))
            .collect::<Vec<_>>()
    };
    [
        names("\n[dependencies]\n"),
        names("\n[target.'cfg(windows)'.dependencies]\n"),
    ]
    .concat()
}

/// Whether the code uses a name from outside its own module.
fn mentions(code: &str, name: &str) -> bool {
    let path = format!("{name}::");
    code.match_indices(&path).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        before.is_none_or(|c| !c.is_alphanumeric() && c != '_' && c != ':')
    })
}

#[test]
fn modules_use_only_what_they_may() {
    for (module, allowed) in ALLOWED {
        let code = code(module);
        // `use crate::{a, b}` would hide the names from this test.
        assert!(!code.contains("crate::{"), "{module} hides what it uses");
        let used: BTreeSet<_> = code
            .split("crate::")
            .skip(1)
            .filter_map(|rest| {
                rest.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next()
            })
            .filter(|name| MODULES.contains(name))
            .collect();
        for name in used {
            assert!(
                name == module || allowed.contains(&name),
                "{module} uses {name}"
            );
        }
    }
}

/// Holds the arrows of docs/boards/architecture.png, by its source, to the
/// table above. The picture leaves out the rules, which everything uses.
#[test]
fn the_picture_shows_the_same_borders() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../docs/boards/architecture.excalidraw"
    );
    let board = fs::read_to_string(path).unwrap();
    let drawn: BTreeSet<_> = board
        .split("\"uses\": \"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().to_owned())
        .collect();
    let allowed: BTreeSet<_> = ALLOWED
        .iter()
        .flat_map(|(from, all)| all.iter().map(move |to| (from, *to)))
        .filter(|(_, to)| *to != "rules")
        .map(|(from, to)| format!("{from} {to}"))
        .collect();
    assert_eq!(drawn, allowed);
}

#[test]
fn only_the_suites_call_cryptography() {
    let crates = dependencies();
    assert!(crates.len() > 10, "{crates:?}");
    for module in MODULES {
        let code = code(module);
        for name in &crates {
            if module == "suites" || NOT_CRYPTOGRAPHY.contains(&name.as_str()) {
                continue;
            }
            assert!(!mentions(&code, name), "{module} uses {name}");
        }
    }
    // The search finds what it looks for.
    let suites = code("suites");
    for name in [SIGNALS, FILE_NUMBERS] {
        assert!(!mentions(&suites, name), "the suites use {name}");
    }
    for name in crates
        .iter()
        .filter(|name| !["base64ct", SIGNALS, FILE_NUMBERS].contains(&name.as_str()))
    {
        assert!(mentions(&suites, name), "the suites do not use {name}");
    }
}

/// The command gets no private way in. It is a program like any other. Only the
/// part that writes files takes signals and reads file numbers.
#[test]
fn the_command_uses_the_public_library_only() {
    let mut files = Vec::new();
    rust_files(&source("command"), &mut files);
    assert!(!files.is_empty());
    for path in files {
        let code = fs::read_to_string(&path).unwrap();
        let writes =
            path == source("command/output.rs") || path == source("command/output/tests.rs");
        for name in dependencies() {
            if writes && [SIGNALS, FILE_NUMBERS].contains(&name.as_str()) {
                continue;
            }
            assert!(!mentions(&code, &name), "{} uses {name}", path.display());
        }
    }
}
