// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Checked keys, their text form and their identifiers.

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::rules::{Error, ErrorKind, Result, VERSION};
use crate::suites::{self, Suite, Use, fingerprint};

const CHECK_SIZE: usize = 4;

/// The kind of a key as its text names it.
#[derive(Clone, Copy)]
struct Kind {
    purpose: Use,
    secret: bool,
}

impl Kind {
    fn word(self) -> &'static str {
        match (self.purpose, self.secret) {
            (Use::Encryption, false) => "public-encryption",
            (Use::Encryption, true) => "secret-decryption",
            (Use::Signing, false) => "public-verification",
            (Use::Signing, true) => "secret-signing",
        }
    }

    fn size(self, suite: Suite) -> usize {
        let sizes = suite.sizes();
        match (self.purpose, self.secret) {
            (Use::Encryption, false) => sizes.encryption_key,
            (Use::Encryption, true) => sizes.decryption_seed,
            (Use::Signing, false) => sizes.verification_key,
            (Use::Signing, true) => sizes.signing_seed,
        }
    }
}

/// A checked public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Public {
    pub(crate) suite: Suite,
    purpose: Use,
    pub(crate) id: [u8; 32],
    pub(crate) bytes: Vec<u8>,
}

/// The secret half of a key. It is overwritten when it is dropped.
pub(crate) type Seed = Zeroizing<Vec<u8>>;

pub(crate) fn generate(suite: Suite, purpose: Use) -> Result<(Public, Seed)> {
    let (seed, public) = suites::generate_key(suite, purpose).map_err(|_| {
        Error::new(
            ErrorKind::Failed,
            "This system could not make a key for the suite.",
        )
    })?;
    Ok((Public::new(suite, purpose, public), seed))
}

impl Public {
    fn new(suite: Suite, purpose: Use, bytes: Vec<u8>) -> Self {
        let word = match purpose {
            Use::Encryption => " recipient",
            Use::Signing => " signer",
        };
        let id = fingerprint(&[
            VERSION.as_bytes(),
            word.as_bytes(),
            &suite.number().to_be_bytes(),
            &bytes,
        ]);
        Self {
            suite,
            purpose,
            id,
            bytes,
        }
    }

    /// Reads a key file that holds a public key for this purpose.
    pub(crate) fn parse(text: &[u8], purpose: Use) -> Result<Self> {
        let kind = Kind {
            purpose,
            secret: false,
        };
        let (suite, bytes) = decode(text, kind)?;
        suite
            .check_public_key(purpose, &bytes)
            .map_err(|_| bad_key("The public key is not valid."))?;
        Ok(Self::new(suite, purpose, bytes.to_vec()))
    }

    pub(crate) fn text(&self) -> String {
        let kind = Kind {
            purpose: self.purpose,
            secret: false,
        };
        encode(self.suite, kind, &self.bytes).to_string()
    }
}

/// Reads a key file that holds a secret key for this purpose.
pub(crate) fn parse_secret(text: &[u8], purpose: Use) -> Result<(Public, Seed)> {
    let kind = Kind {
        purpose,
        secret: true,
    };
    let (suite, seed) = decode(text, kind)?;
    let public = suite
        .public_key(purpose, &seed)
        .map_err(|_| bad_key("The secret key is not valid."))?;
    Ok((Public::new(suite, purpose, public), seed))
}

pub(crate) fn secret_text(suite: Suite, purpose: Use, seed: &[u8]) -> Zeroizing<String> {
    let kind = Kind {
        purpose,
        secret: true,
    };
    encode(suite, kind, seed)
}

/// Stands for a secret key wherever it could be printed by mistake.
pub(crate) fn hidden_text(suite: Suite, purpose: Use) -> String {
    let kind = Kind {
        purpose,
        secret: true,
    };
    prefix(suite, kind) + "[hidden]"
}

fn prefix(suite: Suite, kind: Kind) -> String {
    format!("hfc0.{}.{}.", kind.word(), suite.name())
}

fn check(suite: Suite, kind: Kind, key: &[u8]) -> [u8; CHECK_SIZE] {
    let [a, b, c, d, ..] = fingerprint(&[prefix(suite, kind).as_bytes(), key]);
    [a, b, c, d]
}

fn encode(suite: Suite, kind: Kind, key: &[u8]) -> Zeroizing<String> {
    let mut data = Zeroizing::new(Vec::with_capacity(key.len() + CHECK_SIZE));
    data.extend_from_slice(key);
    data.extend_from_slice(&check(suite, kind, key));
    let encoded = Zeroizing::new(Base64UrlUnpadded::encode_string(&data));
    // Reserving the full length keeps the text from being moved and left behind.
    let prefix = prefix(suite, kind);
    let mut text = Zeroizing::new(String::with_capacity(prefix.len() + encoded.len()));
    text.push_str(&prefix);
    text.push_str(&encoded);
    text
}

/// Returns the suite and the bytes of the one key in a key file. No error
/// repeats any part of the text, because a secret key may be in the wrong
/// place.
fn decode(text: &[u8], kind: Kind) -> Result<(Suite, Seed)> {
    let line = only_line(text)?;
    let mut parts = line.split('.');
    let (Some("hfc0"), Some(word), Some(name), Some(encoded), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(bad_key("The text is not a key of this format."));
    };
    if word != kind.word() {
        return Err(Error::new(
            ErrorKind::BadKey,
            format!("The key is of another kind. Needed here: {}.", kind.word()),
        ));
    }
    let suite = Suite::by_name(name)
        .ok_or_else(|| bad_key("The key names a suite that does not exist."))?;
    let size = kind.size(suite);
    let mut data = Zeroizing::new(vec![0; size + CHECK_SIZE]);
    if encoded.len() != Base64UrlUnpadded::encoded_len(&data) {
        return Err(bad_key("The key has the wrong length for its suite."));
    }
    let decoded = Base64UrlUnpadded::decode(encoded, &mut data).map(<[u8]>::len);
    if decoded != Ok(size + CHECK_SIZE) {
        return Err(bad_key("The key is not in base64url form without padding."));
    }
    let sum = data.split_off(size);
    if sum != check(suite, kind, &data) {
        return Err(bad_key(
            "The check at the end of the key does not match. Copy the key again.",
        ));
    }
    Ok((suite, data))
}

/// Finds the line with the key and allows nothing else but comments and empty
/// lines.
fn only_line(text: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(text).map_err(|_| bad_key("The key file is not UTF-8 text."))?;
    let mut found = None;
    for line in text.split_inclusive('\n') {
        // A CR belongs to the end of a line only if an LF follows it.
        let line = match line.strip_suffix('\n') {
            Some(ended) => ended.strip_suffix('\r').unwrap_or(ended),
            None => line,
        };
        if line.contains('\r') {
            return Err(bad_key("The key file has a CR that does not end a line."));
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if found.replace(line).is_some() {
            return Err(bad_key("The key file holds more than one key."));
        }
    }
    found.ok_or_else(|| bad_key("The key file holds no key."))
}

fn bad_key(message: &str) -> Error {
    Error::new(ErrorKind::BadKey, message)
}
