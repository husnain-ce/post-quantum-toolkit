// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What the tests share. Not every test file uses all of it.
#![allow(dead_code)]

pub mod json;

use std::path::PathBuf;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use hybrid_file_crypto::{
    DecryptionKey, EncryptionKey, OpenOptions, Policy, SealOptions, SigningKey, VerificationKey,
};
use sha2::{Digest, Sha256};

use json::Json;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn base64(text: &str) -> Vec<u8> {
    Base64::decode_vec(text).expect("base64 in a test file")
}

pub fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Writes the text of a key with a correct check, whatever the bytes are.
pub fn key_text(kind: &str, suite: &str, key: &[u8]) -> String {
    let prefix = format!("hfc0.{kind}.{suite}.");
    let sum = Sha256::digest([prefix.as_bytes(), key].concat());
    prefix + &Base64UrlUnpadded::encode_string(&[key, &sum[..4]].concat())
}

/// The bytes inside the text of a key, without the check.
pub fn key_bytes(text: &str) -> Vec<u8> {
    let encoded = text.rsplit('.').next().expect("a key");
    let mut data = Base64UrlUnpadded::decode_vec(encoded).expect("a key");
    data.truncate(data.len() - 4);
    data
}

/// Reads a file from kit/vectors. HFC_VECTORS can name another vectors.json, to
/// try a new one before it replaces the shared file.
pub fn vector_file(name: &str) -> Json {
    let shared = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(name);
    let path = match std::env::var_os("HFC_VECTORS") {
        Some(other) if name == "vectors.json" => other.into(),
        _ => shared,
    };
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    Json::parse(&text)
}

/// A policy with the keys for it.
pub struct Setup {
    pub policy: Policy,
    pub keys: Vec<DecryptionKey>,
    pub signer: Option<SigningKey>,
}

impl Setup {
    pub fn new(suite: &str, signed: bool, recipients: usize) -> Self {
        Self {
            policy: Policy::new("archive", suite, signed).unwrap(),
            keys: (0..recipients)
                .map(|_| DecryptionKey::generate(suite).unwrap())
                .collect(),
            signer: signed.then(|| SigningKey::generate(suite).unwrap()),
        }
    }

    pub fn recipients(&self) -> Vec<&EncryptionKey> {
        self.keys.iter().map(DecryptionKey::public).collect()
    }

    pub fn trusted(&self) -> Vec<&VerificationKey> {
        self.signer.iter().map(SigningKey::public).collect()
    }

    pub fn seal_options<'a>(&'a self, recipients: &'a [&'a EncryptionKey]) -> SealOptions<'a> {
        SealOptions {
            recipients,
            signing_key: self.signer.as_ref(),
            ..SealOptions::new(&self.policy, "archive")
        }
    }

    pub fn open_options<'a>(&'a self, trusted: &'a [&'a VerificationKey]) -> OpenOptions<'a> {
        let key = self.keys.last().expect("a setup with a recipient");
        OpenOptions {
            trusted_signers: trusted,
            ..OpenOptions::new(&self.policy, "archive", key)
        }
    }

    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        hybrid_file_crypto::seal(plaintext, &self.seal_options(&self.recipients())).unwrap()
    }
}

/// Runs `check` for the numbers below `n` on four threads.
pub fn in_parallel(n: usize, check: impl Fn(usize) + Sync) {
    const WORKERS: usize = 4;
    let check = &check;
    std::thread::scope(|scope| {
        for worker in 0..WORKERS {
            scope.spawn(move || (worker..n).step_by(WORKERS).for_each(check));
        }
    });
}
