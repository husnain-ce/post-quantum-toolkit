// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{DecryptionKey, EncryptionKey, Id, Policy, SigningKey, VerificationKey};
use crate::DEFAULT_MAX_PLAINTEXT;
use crate::envelope::{self, ReadRequest, WriteRequest};
use crate::rules::Result;

/// What [`seal`] needs besides the plaintext. Start with [`SealOptions::new`]
/// and set the fields that you need.
#[derive(Clone, Copy, Debug)]
pub struct SealOptions<'a> {
    /// The policy decides the suite and whether the file is signed.
    pub policy: &'a Policy,
    /// What the file is for. The reader must ask for the same purpose.
    pub purpose: &'a str,
    /// The 1 to 64 keys that can open the file.
    pub recipients: &'a [&'a EncryptionKey],
    /// Needed exactly if the policy signs the purpose.
    pub signing_key: Option<&'a SigningKey>,
    /// The most bytes to encrypt, or none for [`DEFAULT_MAX_PLAINTEXT`].
    pub max_plaintext: Option<u64>,
    /// Seconds since 1970, or none for the clock of the system.
    pub now: Option<u64>,
}

impl<'a> SealOptions<'a> {
    /// Options with no recipient yet and the defaults for the rest.
    #[must_use]
    pub fn new(policy: &'a Policy, purpose: &'a str) -> Self {
        Self {
            policy,
            purpose,
            recipients: &[],
            signing_key: None,
            max_plaintext: None,
            now: None,
        }
    }
}

/// What [`open`] needs besides the file. Start with [`OpenOptions::new`] and
/// set the fields that you need.
#[derive(Clone, Copy, Debug)]
pub struct OpenOptions<'a> {
    /// The policy decides which suites are read and whether a signature is
    /// needed.
    pub policy: &'a Policy,
    /// What you expect the file to be for.
    pub purpose: &'a str,
    /// The key of one recipient.
    pub key: &'a DecryptionKey,
    /// The signers to accept. Leave it empty if the policy does not sign the
    /// purpose.
    pub trusted_signers: &'a [&'a VerificationKey],
    /// The most bytes to decrypt, or none for [`DEFAULT_MAX_PLAINTEXT`].
    pub max_plaintext: Option<u64>,
    /// Seconds since 1970, or none for the clock of the system.
    pub now: Option<u64>,
}

impl<'a> OpenOptions<'a> {
    /// Options that trust no signer yet, with the defaults for the rest.
    #[must_use]
    pub fn new(policy: &'a Policy, purpose: &'a str, key: &'a DecryptionKey) -> Self {
        Self {
            policy,
            purpose,
            key,
            trusted_signers: &[],
            max_plaintext: None,
            now: None,
        }
    }
}

/// What a file that was opened says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header {
    /// The name of the suite.
    pub suite: &'static str,
    /// The policy that the writer used.
    pub policy_id: Id,
    /// The version of that policy.
    pub policy_version: u64,
    /// When the file was made, in seconds since 1970, by the writer's clock.
    pub time: u64,
    /// What the file is for.
    pub purpose: String,
    /// Who signed the file, or none if it is not signed.
    pub signer_id: Option<Id>,
    /// The keys that the file was made for.
    pub recipient_ids: Vec<Id>,
}

/// What a file says about itself, before any check. Anybody could have written
/// these fields. Do not decide anything by them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnverifiedHeader {
    /// The name of the suite.
    pub suite: &'static str,
    /// The policy that the file names.
    pub policy_id: Id,
    /// The version of that policy.
    pub policy_version: u64,
    /// The time in the file, in seconds since 1970.
    pub time: u64,
    /// The purpose in the file.
    pub purpose: String,
    /// The signer that the file names, or none if it is not signed.
    pub signer_id: Option<Id>,
    /// The keys that the file says it was made for.
    pub recipient_ids: Vec<Id>,
}

/// A file that passed every check. `Debug` does not show the plaintext.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenedFile {
    /// What the sender encrypted.
    pub plaintext: Vec<u8>,
    /// The checked fields of the file.
    pub header: Header,
}

impl fmt::Debug for OpenedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedFile")
            .field("plaintext", &format_args!("[hidden]"))
            .field("header", &self.header)
            .finish()
    }
}

/// Encrypts `plaintext` for the recipients, and signs the file if the policy
/// asks for it.
///
/// # Errors
/// [`BadArgument`](crate::ErrorKind::BadArgument) if the options do not fit the
/// policy or each other, [`NotAllowed`](crate::ErrorKind::NotAllowed) if the
/// policy does not know the purpose, [`TooLarge`](crate::ErrorKind::TooLarge)
/// if the plaintext is over the limit and
/// [`Failed`](crate::ErrorKind::Failed) if a cryptographic operation failed.
pub fn seal(plaintext: impl AsRef<[u8]>, options: &SealOptions<'_>) -> Result<Vec<u8>> {
    envelope::seal(
        plaintext.as_ref(),
        WriteRequest {
            policy: &options.policy.0,
            purpose: options.purpose,
            recipients: options.recipients.iter().map(|key| &key.0).collect(),
            signer: options.signing_key.map(SigningKey::secret),
            limit: options.max_plaintext.unwrap_or(DEFAULT_MAX_PLAINTEXT),
            now: options.now.unwrap_or_else(clock),
        },
    )
}

/// Checks and decrypts a file. After an error there is no plaintext, not even a
/// part of it.
///
/// # Errors
/// Every kind but [`BadKey`](crate::ErrorKind::BadKey) and
/// [`BadPolicy`](crate::ErrorKind::BadPolicy). A file that fails a
/// cryptographic check gives [`Failed`](crate::ErrorKind::Failed) with a
/// message that does not say which check it was.
pub fn open(file: impl AsRef<[u8]>, options: &OpenOptions<'_>) -> Result<OpenedFile> {
    let trusted: Vec<_> = options.trusted_signers.iter().map(|key| &key.0).collect();
    let (mut plaintext, header) = envelope::open(
        file.as_ref(),
        &ReadRequest {
            policy: &options.policy.0,
            purpose: options.purpose,
            key: options.key.secret(),
            trusted: &trusted,
            limit: options.max_plaintext.unwrap_or(DEFAULT_MAX_PLAINTEXT),
            now: options.now.unwrap_or_else(clock),
        },
    )?;
    Ok(OpenedFile {
        plaintext: std::mem::take(&mut *plaintext),
        header: describe(header),
    })
}

/// Reads the header of a file without a key, and checks the structure only.
///
/// # Errors
/// [`BadFile`](crate::ErrorKind::BadFile) if the structure is wrong and
/// [`TooLarge`](crate::ErrorKind::TooLarge) above the limit of the format.
pub fn inspect(file: impl AsRef<[u8]>) -> Result<UnverifiedHeader> {
    let header = describe(envelope::inspect(file.as_ref())?);
    Ok(UnverifiedHeader {
        suite: header.suite,
        policy_id: header.policy_id,
        policy_version: header.policy_version,
        time: header.time,
        purpose: header.purpose,
        signer_id: header.signer_id,
        recipient_ids: header.recipient_ids,
    })
}

/// The longest file that [`open`] looks at for this limit on the plaintext, or
/// for [`DEFAULT_MAX_PLAINTEXT`] if there is none. Read one byte more than this
/// to notice a longer file.
///
/// # Errors
/// [`BadArgument`](crate::ErrorKind::BadArgument) above 4 GiB.
pub fn file_limit(max_plaintext: Option<u64>) -> Result<u64> {
    envelope::max_file(max_plaintext.unwrap_or(DEFAULT_MAX_PLAINTEXT))
}

fn describe(header: envelope::Header) -> Header {
    Header {
        suite: header.suite.name(),
        policy_id: Id(header.policy_id),
        policy_version: header.policy_version,
        time: header.time,
        purpose: header.purpose,
        signer_id: header.signer_id.map(Id),
        recipient_ids: header.recipient_ids.into_iter().map(Id).collect(),
    }
}

/// A clock before 1970 gives zero, which the envelope refuses.
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}
