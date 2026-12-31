// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reads the options of one command.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::{Failure, Result};

/// How often an option can be given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Count {
    Once,
    AtMostOnce,
    OnceOrMore,
    Any,
    /// It takes no value.
    Switch,
}

/// The options of a command, with what was given for each.
pub struct Options {
    known: &'static [(&'static str, Count)],
    given: Vec<(&'static str, OsString)>,
}

pub fn is_help(arg: &OsString) -> bool {
    arg == "-h" || arg == "--help"
}

impl Options {
    pub fn parse(known: &'static [(&'static str, Count)], args: &[OsString]) -> Result<Self> {
        let mut options = Self {
            known,
            given: Vec::new(),
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if is_help(arg) {
                return Err(Failure::Help);
            }
            options.add(arg, &mut args)?;
        }
        for (name, count) in known {
            let needed = matches!(count, Count::Once | Count::OnceOrMore);
            if needed && options.all(name).next().is_none() {
                return Err(wrong(format!("--{name} is missing. Run hfc help.")));
            }
        }
        Ok(options)
    }

    fn add<'a>(
        &mut self,
        arg: &OsString,
        rest: &mut impl Iterator<Item = &'a OsString>,
    ) -> Result<()> {
        if !arg.as_encoded_bytes().starts_with(b"-") || arg == "-" || arg == "--" {
            return Err(wrong("There is an argument too many. Run hfc help."));
        }
        // Only the text form can be cut at the equals sign without a system
        // call of its own.
        let Some(text) = arg.to_str() else {
            return Err(wrong(
                "Put a space instead of = before a name that is not UTF-8 text.",
            ));
        };
        let (word, attached) = match text.split_once('=') {
            Some((word, value)) => (word, Some(OsString::from(value))),
            None => (text, None),
        };
        let found = word
            .strip_prefix("--")
            .and_then(|name| self.known.iter().find(|(known, _)| *known == name));
        let Some(&(name, count)) = found else {
            return Err(wrong(format!("There is no option {word}. Run hfc help.")));
        };
        if !matches!(count, Count::OnceOrMore | Count::Any) && self.all(name).next().is_some() {
            // A second value could silently change which key or policy is used.
            return Err(wrong(format!("Give --{name} only once.")));
        }
        let value = match (count, attached) {
            (Count::Switch, None) => OsString::new(),
            (Count::Switch, Some(_)) => {
                return Err(wrong(format!("--{name} takes no value.")));
            }
            (_, Some(value)) => value,
            (_, None) => rest
                .next()
                .filter(|value| *value == "-" || !value.as_encoded_bytes().starts_with(b"-"))
                .ok_or_else(|| {
                    wrong(format!(
                        "--{name} needs a value. If the value starts with a dash, \
                         write --{name}=VALUE."
                    ))
                })?
                .clone(),
        };
        if count != Count::Switch && value.is_empty() {
            return Err(wrong(format!("Give --{name} a value that is not empty.")));
        }
        self.given.push((name, value));
        Ok(())
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a OsString> {
        self.given
            .iter()
            .filter(move |(given, _)| *given == name)
            .map(|(_, value)| value)
    }

    pub fn is_given(&self, name: &str) -> bool {
        self.all(name).next().is_some()
    }

    pub fn path(&self, name: &str) -> Option<PathBuf> {
        self.all(name).next().map(PathBuf::from)
    }

    pub fn paths(&self, name: &str) -> Vec<PathBuf> {
        self.all(name).map(PathBuf::from).collect()
    }

    /// The value of an option that `parse` has made sure of.
    pub fn needed_path(&self, name: &str) -> Result<PathBuf> {
        self.path(name)
            .ok_or_else(|| wrong(format!("--{name} is missing. Run hfc help.")))
    }

    pub fn needed_text(&self, name: &str) -> Result<String> {
        self.needed_path(name)?
            .into_os_string()
            .into_string()
            .map_err(|_| wrong(format!("The value of --{name} is not UTF-8 text.")))
    }
}

/// Reads the arguments of a command that takes one file and no options.
pub fn one_file(args: &[OsString], problem: &str) -> Result<PathBuf> {
    match args {
        [first, ..] if is_help(first) => Err(Failure::Help),
        [end, file] if end == "--" && !file.is_empty() => Ok(file.into()),
        [file] if file == "-" || !file.is_empty() && !file.as_encoded_bytes().starts_with(b"-") => {
            Ok(file.into())
        }
        _ => Err(wrong(problem)),
    }
}

fn wrong(message: impl Into<String>) -> Failure {
    Failure::Use(message.into())
}
