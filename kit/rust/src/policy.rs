// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reads the text that says which suites a program may write and read for each
//! purpose, and answers questions about it.

mod parse;

use std::fmt;

use crate::rules::{Error, ErrorKind, Result, valid_purpose, write_hex};
use crate::suites::{Suite, random};

/// How far the time in a file may be in front of the clock.
const MAX_AHEAD: u64 = 300;

/// What the policy allows for one kind of file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    name: String,
    pub(crate) write: Suite,
    read: Vec<Suite>,
    pub(crate) signed: bool,
    min_version: u64,
}

/// A checked policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    pub(crate) id: [u8; 32],
    pub(crate) version: u64,
    rules: Vec<Rule>,
}

/// The fields of a file that the policy judges.
pub(crate) struct Claims<'a> {
    pub(crate) suite: Suite,
    pub(crate) policy_id: [u8; 32],
    pub(crate) policy_version: u64,
    pub(crate) time: u64,
    pub(crate) purpose: &'a str,
    pub(crate) signed: bool,
}

impl Policy {
    /// Makes version 1 of a policy with one purpose and a fresh ID.
    pub(crate) fn new(purpose: &str, suite: Suite, signed: bool) -> Result<Self> {
        if !valid_purpose(purpose.as_bytes()) {
            return Err(Error::new(
                ErrorKind::BadArgument,
                "The purpose is not a valid name. Use a-z, 0-9, '.', '_' and '-', at most 63.",
            ));
        }
        let mut id = [0; 32];
        random(&mut id).map_err(|_| {
            Error::new(ErrorKind::Failed, "This system could not make a policy ID.")
        })?;
        Ok(Self {
            id,
            version: 1,
            rules: vec![Rule {
                name: purpose.to_owned(),
                write: suite,
                read: vec![suite],
                signed,
                min_version: 1,
            }],
        })
    }

    pub(crate) fn parse(text: &[u8]) -> Result<Self> {
        parse::parse(text)
    }

    /// The rules for a purpose.
    pub(crate) fn find(&self, purpose: &str) -> Result<&Rule> {
        self.rules
            .iter()
            .find(|rule| rule.name == purpose)
            .ok_or_else(|| not_allowed("The policy does not know this purpose."))
    }

    pub(crate) fn signs_any(&self) -> bool {
        self.rules.iter().any(|rule| rule.signed)
    }

    /// Succeeds if a file with these claims may be read for the purpose at the
    /// time `now`.
    pub(crate) fn allow(&self, purpose: &str, claims: &Claims<'_>, now: u64) -> Result<()> {
        let rule = self.find(purpose)?;
        let problem = if claims.purpose != purpose {
            "The file was made for another purpose."
        } else if claims.policy_id != self.id {
            "The file was made under another policy."
        } else if !rule.read.contains(&claims.suite) {
            "The policy does not allow reading this suite."
        } else if claims.policy_version < rule.min_version {
            "The file was made under a policy version that is no longer accepted."
        } else if claims.policy_version > self.version {
            "The file was made under a later version of the policy. Update the policy."
        } else if claims.time > now.saturating_add(MAX_AHEAD) {
            "The time in the file is in the future. Check the clock of this computer."
        } else if rule.signed && !claims.signed {
            "The policy asks for a signature, and the file has none."
        } else if !rule.signed && claims.signed {
            "The file is signed, and the policy says that signatures are not checked here."
        } else {
            return Ok(());
        };
        Err(not_allowed(problem))
    }
}

/// The policy as a document.
impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hfc0 policy\nid ")?;
        write_hex(f, &self.id)?;
        writeln!(f, "\nversion {}", self.version)?;
        for rule in &self.rules {
            let read: Vec<_> = rule.read.iter().map(|suite| suite.name()).collect();
            writeln!(
                f,
                "purpose {} write={} read={} signed={} min-version={}",
                rule.name,
                rule.write.name(),
                read.join(","),
                if rule.signed { "yes" } else { "no" },
                rule.min_version
            )?;
        }
        Ok(())
    }
}

fn not_allowed(message: &str) -> Error {
    Error::new(ErrorKind::NotAllowed, message)
}
