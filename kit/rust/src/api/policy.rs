// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fmt;

use super::{Id, suite_named};
use crate::policy;
use crate::rules::Result;

/// Says which suites a program may write and read for each purpose, and which
/// purposes are signed. `Display` writes the document that
/// [`Policy::parse`] reads, without the comments it had.
///
/// Whoever can change the policy decides what is encrypted and to which
/// standard. Get it from a place that you trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy(pub(super) policy::Policy);

impl Policy {
    /// Makes version 1 of a policy with a random ID and one purpose, which
    /// writes and reads one suite. For more, edit the document.
    ///
    /// # Errors
    /// [`BadArgument`](crate::ErrorKind::BadArgument) if the purpose is not a
    /// valid name or there is no such suite.
    pub fn new(purpose: &str, suite: &str, signed: bool) -> Result<Self> {
        policy::Policy::new(purpose, suite_named(suite)?, signed).map(Self)
    }

    /// Reads a UTF-8 document of at most 65536 bytes with LF line endings. It
    /// cannot tell whether somebody has put an older version back.
    ///
    /// # Errors
    /// [`BadPolicy`](crate::ErrorKind::BadPolicy), with the number of the line.
    pub fn parse(text: impl AsRef<[u8]>) -> Result<Self> {
        policy::Policy::parse(text.as_ref()).map(Self)
    }

    /// Stays the same in every version of the policy.
    #[must_use]
    pub fn id(&self) -> Id {
        Id(self.0.id)
    }

    /// The highest policy version that is accepted when opening a file.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.0.version
    }

    /// Whether at least one purpose is signed. To choose the keys for one call,
    /// use [`Policy::requires_signature`].
    #[must_use]
    pub fn signs_any(&self) -> bool {
        self.0.signs_any()
    }

    /// Whether files for this purpose are signed.
    ///
    /// # Errors
    /// [`NotAllowed`](crate::ErrorKind::NotAllowed) if the policy does not know
    /// the purpose.
    pub fn requires_signature(&self, purpose: &str) -> Result<bool> {
        self.0.find(purpose).map(|rule| rule.signed)
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
