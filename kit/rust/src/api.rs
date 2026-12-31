// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The public calls. They fill in the defaults and hand over to the envelope.

mod files;
mod keys;
mod policy;

use std::fmt;

pub use files::{
    Header, OpenOptions, OpenedFile, SealOptions, UnverifiedHeader, file_limit, inspect, open, seal,
};
pub use keys::{DecryptionKey, EncryptionKey, SigningKey, VerificationKey};
pub use policy::Policy;

use crate::rules::{Error, ErrorKind, Result, write_hex};
use crate::suites::Suite;

/// Identifies a key or a policy. `Display` writes 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id([u8; 32]);

impl Id {
    /// The 32 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({self})")
    }
}

fn suite_named(name: &str) -> Result<Suite> {
    Suite::by_name(name).ok_or_else(|| {
        Error::new(
            ErrorKind::BadArgument,
            "There is no such suite. Use hybrid-x25519, hybrid-p384 or pure-1024.",
        )
    })
}
