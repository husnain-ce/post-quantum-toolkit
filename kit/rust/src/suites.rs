// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The only code that calls cryptography. It offers the three suites of the
//! specification behind one type and knows nothing about files, policies or
//! the text form of keys.

mod derive;
mod kem;
mod signature;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use signature::{MLDSA65, MLDSA87};

pub(crate) use derive::Records;

/// Says that a step failed, and never which. Callers turn it into a message
/// that does not help an attacker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Invalid;

type Result<T> = std::result::Result<T, Invalid>;

/// What a key is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Use {
    Encryption,
    Signing,
}

const FILE_KEY_SIZE: usize = 32;

/// The random key that every recipient of a file gets.
pub(crate) type FileKey = Zeroizing<[u8; FILE_KEY_SIZE]>;

/// The length in bytes of every part that depends on the suite.
#[derive(Clone, Copy)]
pub(crate) struct Sizes {
    pub(crate) decryption_seed: usize,
    pub(crate) encryption_key: usize,
    pub(crate) encapsulation: usize,
    pub(crate) signing_seed: usize,
    pub(crate) verification_key: usize,
    pub(crate) signature: usize,
    pub(crate) tag: usize,
}

/// One fixed set of algorithms. The order is the order of the suite numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Suite {
    HybridX25519,
    HybridP384,
    Pure1024,
}

impl Suite {
    pub(crate) const ALL: [Self; 3] = [Self::HybridX25519, Self::HybridP384, Self::Pure1024];

    /// The number that a file carries.
    pub(crate) fn number(self) -> u16 {
        match self {
            Self::HybridX25519 => 1,
            Self::HybridP384 => 2,
            Self::Pure1024 => 3,
        }
    }

    /// The name in keys and policies.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::HybridX25519 => "hybrid-x25519",
            Self::HybridP384 => "hybrid-p384",
            Self::Pure1024 => "pure-1024",
        }
    }

    pub(crate) fn by_number(number: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.number() == number)
    }

    pub(crate) fn by_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    pub(crate) fn sizes(self) -> Sizes {
        match self {
            Self::HybridX25519 => Sizes {
                decryption_seed: 32,
                encryption_key: 1184 + 32,
                encapsulation: 1088 + 32,
                signing_seed: 32 + 32,
                verification_key: MLDSA65.0 + 32,
                signature: MLDSA65.1 + 64,
                tag: 32,
            },
            Self::HybridP384 => Sizes {
                decryption_seed: 32,
                encryption_key: 1568 + 97,
                encapsulation: 1568 + 97,
                signing_seed: 32 + 48,
                verification_key: MLDSA87.0 + 97,
                signature: MLDSA87.1 + 96,
                tag: 48,
            },
            Self::Pure1024 => Sizes {
                decryption_seed: 64,
                encryption_key: 1568,
                encapsulation: 1568,
                signing_seed: 32,
                verification_key: MLDSA87.0,
                signature: MLDSA87.1,
                tag: 48,
            },
        }
    }

    /// The public half for a seed, or an error if the seed is not valid.
    pub(crate) fn public_key(self, purpose: Use, seed: &[u8]) -> Result<Vec<u8>> {
        match purpose {
            Use::Encryption => kem::public_key(self, seed),
            Use::Signing => signature::public_key(self, seed),
        }
    }

    /// The checks of section 3.2.
    pub(crate) fn check_public_key(self, purpose: Use, public: &[u8]) -> Result<()> {
        match purpose {
            Use::Encryption => kem::check_public_key(self, public),
            Use::Signing => signature::check_public_key(self, public),
        }
    }

    /// Encrypts a file key for one recipient. Returns the encapsulation and the
    /// wrapped key.
    pub(crate) fn wrap(
        self,
        encryption_key: &[u8],
        info: &[u8],
        file_key: &FileKey,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        kem::wrap(self, encryption_key, info, file_key)
    }

    /// The reverse of [`Suite::wrap`].
    pub(crate) fn unwrap_key(
        self,
        seed: &[u8],
        info: &[u8],
        enc: &[u8],
        wrapped: &[u8],
    ) -> Result<FileKey> {
        kem::unwrap_key(self, seed, info, enc, wrapped)
    }

    /// Signs the body of a file.
    pub(crate) fn sign(self, seed: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        signature::sign(self, seed, body)
    }

    /// Succeeds only if every part of the signature is valid.
    pub(crate) fn verify(
        self,
        verification_key: &[u8],
        body: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        signature::verify(self, verification_key, body, signature)
    }

    /// Returns the header tag and the cipher for the records.
    pub(crate) fn derive(self, file_key: &FileKey, header: &[u8]) -> Result<(Vec<u8>, Records)> {
        derive::derive(self, file_key, header)
    }
}

/// Draws a seed and returns it with its public half, so that the caller does
/// not have to derive that again.
pub(crate) fn generate_key(suite: Suite, purpose: Use) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let sizes = suite.sizes();
    let size = match purpose {
        Use::Encryption => sizes.decryption_seed,
        Use::Signing => sizes.signing_seed,
    };
    // A seed is refused with a chance near 2^-190. Several refusals in a row
    // mean that this system cannot make the key at all.
    for _ in 0..4 {
        let mut seed = Zeroizing::new(vec![0; size]);
        match purpose {
            Use::Encryption => random(&mut seed)?,
            // The two signing keys are drawn apart, each with its own call.
            Use::Signing => {
                let (first, second) = seed
                    .split_at_mut_checked(signature::MLDSA_SEED)
                    .ok_or(Invalid)?;
                random(first)?;
                random(second)?;
            }
        }
        if let Ok(public) = suite.public_key(purpose, &seed) {
            return Ok((seed, public));
        }
    }
    Err(Invalid)
}

/// Draws a fresh file key.
pub(crate) fn new_file_key() -> Result<FileKey> {
    let mut key = Zeroizing::new([0; FILE_KEY_SIZE]);
    random(key.as_mut_slice())?;
    Ok(key)
}

/// Fills `out` from the random generator of the system.
pub(crate) fn random(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out).map_err(|_| Invalid)
}

/// SHA-256 over the parts, one after the other. Identifiers and the check bytes
/// of a key use it.
pub(crate) fn fingerprint(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// Compares two values without telling by the time where they differ.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests;
