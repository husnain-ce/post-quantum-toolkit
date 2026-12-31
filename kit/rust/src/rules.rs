// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The few things that more than one module needs: errors, the range of a
//! number and the form of a purpose name.

use std::fmt;

/// Starts every text that separates one use of a hash or key from another.
pub(crate) const VERSION: &str = "hybrid-file-crypto/v0";

/// Caps versions and times at JavaScript's largest safe integer.
const MAX_NUMBER: u64 = (1 << 53) - 1;

/// The last second of the year 9999. Above it, a caller has most likely given
/// milliseconds, and a file from the future would look old.
pub(crate) const MAX_NOW: u64 = 253_402_300_799;

const MAX_PURPOSE_LENGTH: usize = 63;

/// What sort of error it is. The kinds are the same in all libraries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The data is over the limit.
    TooLarge,
    /// The bytes do not have the structure of a file.
    BadFile,
    /// The policy or the list of trusted signers says no.
    NotAllowed,
    /// The file was made for other keys.
    NoKey,
    /// A cryptographic operation failed. When opening a file, the error does
    /// not say which check it was.
    Failed,
    /// The text is not a valid key of the kind asked for.
    BadKey,
    /// The text is not a valid policy.
    BadPolicy,
    /// The call itself is wrong.
    BadArgument,
}

impl ErrorKind {
    /// The code that all libraries share, such as `not-allowed`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::BadFile => "bad-file",
            Self::NotAllowed => "not-allowed",
            Self::NoKey => "no-key",
            Self::Failed => "failed",
            Self::BadKey => "bad-key",
            Self::BadPolicy => "bad-policy",
            Self::BadArgument => "bad-argument",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The type of every error that this crate returns. Decide by the kind. The
/// message is for people and contains no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Callers never put a secret, or the text of a key, in the message.
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// What sort of error it is.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// One plain sentence or two, for the person reading the error.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// The result of every call that can fail.
pub type Result<T> = std::result::Result<T, Error>;

/// Whether `n` can be a version or a time.
pub(crate) fn valid_number(n: u64) -> bool {
    (1..=MAX_NUMBER).contains(&n)
}

/// Whether `name` can be the name of a purpose.
pub(crate) fn valid_purpose(name: &[u8]) -> bool {
    let word = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    name.len() <= MAX_PURPOSE_LENGTH
        && name.first().is_some_and(word)
        && name.iter().all(|c| word(c) || b"._-".contains(c))
}

/// Writes bytes as lowercase hex digits.
pub(crate) fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}
