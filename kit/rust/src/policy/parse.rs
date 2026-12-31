// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reads a policy document line by line.

use super::{Policy, Rule};
use crate::rules::{Error, ErrorKind, Result, valid_number, valid_purpose};
use crate::suites::Suite;

const MAX_TEXT: usize = 65536;
const MAX_PURPOSES: usize = 256;

/// A sentence about one line. The caller adds the number of the line.
type Line<T> = std::result::Result<T, &'static str>;

pub(super) fn parse(text: &[u8]) -> Result<Policy> {
    if text.len() > MAX_TEXT {
        return Err(bad_policy(None, "the policy is longer than 65536 bytes"));
    }
    let text =
        std::str::from_utf8(text).map_err(|_| bad_policy(None, "the policy is not UTF-8 text"))?;
    let mut policy = Policy {
        id: [0; 32],
        version: 0,
        rules: Vec::new(),
    };
    // Counts the lines with content.
    let mut seen = 0_usize;
    for (number, line) in (1..).zip(text.split('\n')) {
        let bad = |problem| bad_policy(Some(number), problem);
        if line.contains('\r') {
            return Err(bad("lines must end with LF only, without CR"));
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match seen {
            0 if line == "hfc0 policy" => {}
            0 => return Err(bad("the first line must be: hfc0 policy")),
            1 => policy.id = parse_id(line).map_err(bad)?,
            2 => policy.version = parse_version(line).map_err(bad)?,
            _ => {
                let rule = parse_rule(&policy, line).map_err(bad)?;
                policy.rules.push(rule);
            }
        }
        seen += 1;
    }
    if policy.rules.is_empty() {
        return Err(bad_policy(None, "the policy has no purpose"));
    }
    Ok(policy)
}

fn parse_id(line: &str) -> Line<[u8; 32]> {
    line.strip_prefix("id ")
        .and_then(unhex)
        .ok_or("the second line must be: id, a space and 64 lowercase hex digits")
}

fn unhex(digits: &str) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = digits.as_bytes().as_chunks::<2>();
    let mut id = [0; 32];
    if pairs.len() != id.len() || !rest.is_empty() {
        return None;
    }
    for (byte, [high, low]) in id.iter_mut().zip(pairs) {
        *byte = digit(*high)? << 4 | digit(*low)?;
    }
    Some(id)
}

fn parse_version(line: &str) -> Line<u64> {
    let value = line
        .strip_prefix("version ")
        .ok_or("the third line must be: version, a space and a number")?;
    parse_number(value)
        .ok_or("the version must be a number from 1 to 9007199254740991 with no leading zero")
}

/// Reads a line with a purpose. `policy` holds everything above that line.
fn parse_rule(policy: &Policy, line: &str) -> Line<Rule> {
    let words: Vec<&str> = line.split(' ').collect();
    let ["purpose", name, write, read, signed, min_version] = words.as_slice() else {
        return Err(
            "a purpose line is: purpose NAME write=SUITE read=SUITES signed=yes|no min-version=N",
        );
    };
    if !valid_purpose(name.as_bytes()) {
        return Err("the purpose name is not valid");
    }
    if policy.find(name).is_ok() {
        return Err("this purpose is in the policy twice");
    }
    if policy.rules.len() == MAX_PURPOSES {
        return Err("the policy has more than 256 purposes");
    }
    let write = write
        .strip_prefix("write=")
        .and_then(Suite::by_name)
        .ok_or("write= must name one suite")?;
    let read = read
        .strip_prefix("read=")
        .and_then(parse_suites)
        .ok_or("read= must list suites once each, in the order of their numbers")?;
    if !read.contains(&write) {
        return Err("the suite in write= must also be in read=");
    }
    let signed = match *signed {
        "signed=yes" => true,
        "signed=no" => false,
        _ => return Err("signed= must be yes or no"),
    };
    let min_version = min_version
        .strip_prefix("min-version=")
        .and_then(parse_number)
        .filter(|least| *least <= policy.version)
        .ok_or("min-version= must be a number from 1 to the version of the policy")?;
    Ok(Rule {
        name: (*name).to_owned(),
        write,
        read,
        signed,
        min_version,
    })
}

fn parse_suites(list: &str) -> Option<Vec<Suite>> {
    let suites = list
        .split(',')
        .map(Suite::by_name)
        .collect::<Option<Vec<_>>>()?;
    suites.is_sorted_by(|a, b| a < b).then_some(suites)
}

/// Stricter than the parser of the language, which allows a sign and leading
/// zeros.
fn parse_number(digits: &str) -> Option<u64> {
    if !matches!(digits.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    digits.parse().ok().filter(|n| valid_number(*n))
}

fn bad_policy(line: Option<usize>, problem: &str) -> Error {
    let place = line.map_or(String::new(), |number| format!(", line {number}"));
    Error::new(
        ErrorKind::BadPolicy,
        format!("The policy cannot be used{place}: {problem}."),
    )
}
