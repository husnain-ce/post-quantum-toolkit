// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Puts the steps of writing and reading a file in order. The other modules do
//! the work of each step.

mod open;
mod seal;

pub(crate) use open::{ReadRequest, inspect, open};
pub(crate) use seal::{WriteRequest, seal};

use crate::format::{self, File, Layout};
use crate::keys::Public;
use crate::rules::{Error, ErrorKind, MAX_NOW, Result, VERSION};
use crate::suites::Suite;

/// A secret key next to its public half.
#[derive(Clone, Copy)]
pub(crate) struct Secret<'a> {
    pub(crate) public: &'a Public,
    pub(crate) seed: &'a [u8],
}

/// What a file says about itself.
pub(crate) struct Header {
    pub(crate) suite: Suite,
    pub(crate) policy_id: [u8; 32],
    pub(crate) policy_version: u64,
    pub(crate) time: u64,
    pub(crate) purpose: String,
    pub(crate) signer_id: Option<[u8; 32]>,
    pub(crate) recipient_ids: Vec<[u8; 32]>,
}

fn describe(suite: Suite, f: &File<'_>) -> Header {
    Header {
        suite,
        policy_id: f.header.policy_id,
        policy_version: f.header.policy_version,
        time: f.header.time,
        purpose: f.header.purpose.to_owned(),
        signer_id: f.header.signer_id,
        recipient_ids: f.header.entries.iter().map(|entry| entry.id).collect(),
    }
}

/// Ties a wrapped file key to the recipient it was made for.
fn recipient_info(suite: Suite, id: &[u8; 32]) -> Vec<u8> {
    [
        VERSION.as_bytes(),
        b" recipient",
        &suite.number().to_be_bytes(),
        id,
    ]
    .concat()
}

fn layout(number: u16) -> Option<Layout> {
    let sizes = Suite::by_number(number)?.sizes();
    Some(Layout {
        encapsulation: sizes.encapsulation,
        tag: sizes.tag,
        signature: sizes.signature,
    })
}

/// Checks the arguments that writing and reading share.
fn check_call(now: u64, limit: u64) -> Result<()> {
    if !(1..=MAX_NOW).contains(&now) {
        return Err(bad_argument(
            "Give the time in whole seconds since 1970, not in milliseconds.",
        ));
    }
    max_file(limit).map(drop)
}

/// The longest file for a limit on the plaintext.
pub(crate) fn max_file(limit: u64) -> Result<u64> {
    format::max_file(limit)
        .ok_or_else(|| bad_argument("The limit on the plaintext must be at most 4 GiB."))
}

fn bad_argument(message: &str) -> Error {
    Error::new(ErrorKind::BadArgument, message)
}

/// Never says which check it was. An attacker who sends changed files could
/// learn from the difference.
fn failed() -> Error {
    Error::new(
        ErrorKind::Failed,
        "The file could not be verified. It was changed, damaged or made with other keys.",
    )
}

fn failed_to_write() -> Error {
    Error::new(
        ErrorKind::Failed,
        "This system could not do the cryptography for the suite.",
    )
}

fn too_large(limit: u64) -> Error {
    Error::new(
        ErrorKind::TooLarge,
        format!(
            "The data is larger than the limit of {limit} bytes. Split it, or raise the limit."
        ),
    )
}

/// The data is within the limits, but this system has no room for the result.
fn no_room() -> Error {
    Error::new(
        ErrorKind::TooLarge,
        "The result does not fit in the memory of this system. Split the input.",
    )
}
