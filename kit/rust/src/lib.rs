// SPDX-License-Identifier: Apache-2.0 OR MIT

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Input must never be able to stop the program.
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
#![doc = include_str!("../README.md")]

mod api;
mod envelope;
mod format;
mod keys;
mod policy;
mod rules;
mod suites;

pub use api::{
    DecryptionKey, EncryptionKey, Header, Id, OpenOptions, OpenedFile, Policy, SealOptions,
    SigningKey, UnverifiedHeader, VerificationKey, file_limit, inspect, open, seal,
};
pub use rules::{Error, ErrorKind, Result};
pub use zeroize::Zeroizing;

/// ML-KEM-768 with X25519, and ML-DSA-65 with Ed25519. The usual choice.
pub const HYBRID_X25519: &str = suites::Suite::HybridX25519.name();
/// ML-KEM-1024 and ML-DSA-87 with P-384.
pub const HYBRID_P384: &str = suites::Suite::HybridP384.name();
/// ML-KEM-1024 and ML-DSA-87 with no second algorithm behind them.
pub const PURE_1024: &str = suites::Suite::Pure1024.name();
/// The names of all suites, in the order of their numbers.
pub const SUITE_NAMES: [&str; 3] = [HYBRID_X25519, HYBRID_P384, PURE_1024];

/// The limit on the plaintext when a call gives none: 256 MiB.
pub const DEFAULT_MAX_PLAINTEXT: u64 = 256 << 20;
