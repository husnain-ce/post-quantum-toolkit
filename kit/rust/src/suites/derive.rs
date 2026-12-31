// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Turns a file key into the header tag and the payload key, and encrypts the
//! records of a file.

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};
use zeroize::Zeroizing;

use super::{FileKey, Invalid, Result, Suite, random};
use crate::rules::VERSION;

const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;

type Key = Zeroizing<[u8; 32]>;

pub(super) fn derive(
    suite: Suite,
    file_key: &FileKey,
    header: &[u8],
) -> Result<(Vec<u8>, Records)> {
    let (tag, payload_key) = keys(suite, file_key, header)?;
    let cipher = Aes256Gcm::new((&*payload_key).into());
    Ok((tag, Records { cipher }))
}

pub(super) fn keys(suite: Suite, file_key: &FileKey, header: &[u8]) -> Result<(Vec<u8>, Key)> {
    match suite {
        Suite::HybridX25519 => {
            let hkdf = Hkdf::<Sha256>::new(None, file_key.as_slice());
            schedule(
                header,
                |info, out| hkdf.expand_multi_info(info, out).map_err(|_| Invalid),
                |key, data| {
                    let mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Invalid)?;
                    Ok(mac.chain_update(data).finalize().into_bytes().to_vec())
                },
            )
        }
        Suite::HybridP384 | Suite::Pure1024 => {
            let hkdf = Hkdf::<Sha384>::new(None, file_key.as_slice());
            schedule(
                header,
                |info, out| hkdf.expand_multi_info(info, out).map_err(|_| Invalid),
                |key, data| {
                    let mac = Hmac::<Sha384>::new_from_slice(key).map_err(|_| Invalid)?;
                    Ok(mac.chain_update(data).finalize().into_bytes().to_vec())
                },
            )
        }
    }
}

/// The order of the steps, which is the same for both hashes.
fn schedule(
    header: &[u8],
    expand: impl Fn(&[&[u8]], &mut [u8]) -> Result<()>,
    mac: impl Fn(&[u8], &[u8]) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, Key)> {
    let mut header_key = Key::default();
    expand(&[VERSION.as_bytes(), b" header"], header_key.as_mut_slice())?;
    let tag = mac(header_key.as_slice(), header)?;
    let mut payload_key = Key::default();
    expand(
        &[VERSION.as_bytes(), b" payload", &tag],
        payload_key.as_mut_slice(),
    )?;
    Ok((tag, payload_key))
}

/// Encrypts and decrypts the pieces of one file. The nonce is random and stands
/// before the ciphertext.
pub(crate) struct Records {
    cipher: Aes256Gcm,
}

impl Records {
    /// Appends the record for one piece to `out`.
    pub(crate) fn seal(
        &self,
        out: &mut Vec<u8>,
        piece: &[u8],
        index: u64,
        last: bool,
    ) -> Result<()> {
        let mut nonce = [0; NONCE_SIZE];
        random(&mut nonce)?;
        out.extend_from_slice(&nonce);
        let start = out.len();
        out.extend_from_slice(piece);
        let text = out.get_mut(start..).ok_or(Invalid)?;
        let tag = self
            .cipher
            .encrypt_inout_detached(&Nonce::from(nonce), &position(index, last), text.into())
            .map_err(|_| Invalid)?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// Appends the piece inside a record to `out`. After an error nothing has
    /// been decrypted.
    pub(crate) fn open(
        &self,
        out: &mut Vec<u8>,
        record: &[u8],
        index: u64,
        last: bool,
    ) -> Result<()> {
        let (nonce, rest) = record.split_first_chunk::<NONCE_SIZE>().ok_or(Invalid)?;
        let (text, tag) = rest.split_last_chunk::<TAG_SIZE>().ok_or(Invalid)?;
        let start = out.len();
        out.extend_from_slice(text);
        let text = out.get_mut(start..).ok_or(Invalid)?;
        self.cipher
            .decrypt_inout_detached(
                &Nonce::from(*nonce),
                &position(index, last),
                text.into(),
                &Tag::from(*tag),
            )
            .map_err(|_| Invalid)
    }
}

/// Binds a record to its place. Records cannot be reordered then, and a file
/// cannot be cut short at a record border.
fn position(index: u64, last: bool) -> [u8; 9] {
    let [a, b, c, d, e, f, g, h] = index.to_be_bytes();
    [a, b, c, d, e, f, g, h, u8::from(last)]
}
