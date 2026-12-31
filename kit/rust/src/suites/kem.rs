// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The HPKE half of a suite: single-shot, base mode, AES-256-GCM.

use hpke::aead::AesGcm256;
use hpke::kdf::{HkdfSha256, HkdfSha384, Kdf};
use hpke::kem::{Kem, MlKem1024, MlKem1024P384, XWingRejectNonContrib};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{FileKey, Invalid, Result, Suite};

const X25519_SIZE: usize = 32;
const MLKEM_SEED: usize = 64;
const P384_SCALAR: usize = 48;

pub(super) fn public_key(suite: Suite, seed: &[u8]) -> Result<Vec<u8>> {
    match suite {
        Suite::HybridX25519 => public_key_of::<XWingRejectNonContrib>(seed),
        Suite::HybridP384 => {
            check_p384_seed(seed)?;
            public_key_of::<MlKem1024P384>(seed)
        }
        Suite::Pure1024 => public_key_of::<MlKem1024>(seed),
    }
}

/// The library checks the length, the ML-KEM coefficients and the P-384 point.
/// It does not check the X25519 part.
pub(super) fn check_public_key(suite: Suite, public: &[u8]) -> Result<()> {
    match suite {
        Suite::HybridX25519 => {
            check_x25519(public)?;
            parse_public::<XWingRejectNonContrib>(public).map(drop)
        }
        Suite::HybridP384 => parse_public::<MlKem1024P384>(public).map(drop),
        Suite::Pure1024 => parse_public::<MlKem1024>(public).map(drop),
    }
}

pub(super) fn wrap(
    suite: Suite,
    public: &[u8],
    info: &[u8],
    file_key: &FileKey,
) -> Result<(Vec<u8>, Vec<u8>)> {
    match suite {
        Suite::HybridX25519 => {
            check_contributes(public)?;
            wrap_with::<XWingRejectNonContrib, HkdfSha256>(public, info, file_key)
        }
        Suite::HybridP384 => wrap_with::<MlKem1024P384, HkdfSha384>(public, info, file_key),
        Suite::Pure1024 => wrap_with::<MlKem1024, HkdfSha384>(public, info, file_key),
    }
}

pub(super) fn unwrap_key(
    suite: Suite,
    seed: &[u8],
    info: &[u8],
    enc: &[u8],
    wrapped: &[u8],
) -> Result<FileKey> {
    match suite {
        Suite::HybridX25519 => {
            check_x25519(enc)?;
            unwrap_with::<XWingRejectNonContrib, HkdfSha256>(seed, info, enc, wrapped)
        }
        Suite::HybridP384 => {
            check_p384_seed(seed)?;
            unwrap_with::<MlKem1024P384, HkdfSha384>(seed, info, enc, wrapped)
        }
        Suite::Pure1024 => unwrap_with::<MlKem1024, HkdfSha384>(seed, info, enc, wrapped),
    }
}

fn public_key_of<K: Kem>(seed: &[u8]) -> Result<Vec<u8>> {
    let secret = K::PrivateKey::from_bytes(seed).map_err(|_| Invalid)?;
    Ok(K::sk_to_pk(&secret).to_bytes().to_vec())
}

fn parse_public<K: Kem>(public: &[u8]) -> Result<K::PublicKey> {
    K::PublicKey::from_bytes(public).map_err(|_| Invalid)
}

fn wrap_with<K: Kem, D: Kdf>(
    public: &[u8],
    info: &[u8],
    file_key: &FileKey,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let public = parse_public::<K>(public)?;
    let (enc, wrapped) = single_shot_seal::<AesGcm256, D, K>(
        &OpModeS::Base,
        &public,
        info,
        file_key.as_slice(),
        b"",
    )
    .map_err(|_| Invalid)?;
    Ok((enc.to_bytes().to_vec(), wrapped))
}

fn unwrap_with<K: Kem, D: Kdf>(
    seed: &[u8],
    info: &[u8],
    enc: &[u8],
    wrapped: &[u8],
) -> Result<FileKey> {
    let secret = K::PrivateKey::from_bytes(seed).map_err(|_| Invalid)?;
    let enc = K::EncappedKey::from_bytes(enc).map_err(|_| Invalid)?;
    let opened =
        single_shot_open::<AesGcm256, D, K>(&OpModeR::Base, &secret, &enc, info, wrapped, b"")
            .map(Zeroizing::new)
            .map_err(|_| Invalid)?;
    let mut file_key = FileKey::default();
    if opened.len() != file_key.len() {
        return Err(Invalid);
    }
    file_key.copy_from_slice(&opened);
    Ok(file_key)
}

/// The X25519 part, which stands last in a key and in an encapsulation.
fn x25519_part(public: &[u8]) -> Result<&[u8; X25519_SIZE]> {
    public.last_chunk().ok_or(Invalid)
}

/// Rejects a public key that is not the shortest form of its value. The library
/// would reduce it silently, and one key would then have two identifiers. The
/// number is little-endian and must be below 2^255 - 19.
fn check_x25519(public: &[u8]) -> Result<()> {
    let [low, middle @ .., high] = x25519_part(public)?;
    let too_large =
        *high > 0x7f || (*high == 0x7f && middle.iter().all(|b| *b == 0xff) && *low >= 0xed);
    if too_large { Err(Invalid) } else { Ok(()) }
}

/// Rejects the few public keys whose shared secret is always zero. The library
/// checks this when it reads and not when it writes. The secret does not
/// matter: X25519 makes every one a multiple of 8, and the keys in question are
/// exactly those that 8 turns into zero.
fn check_contributes(public: &[u8]) -> Result<()> {
    let public = PublicKey::from(*x25519_part(public)?);
    let shared = StaticSecret::from([1; X25519_SIZE]).diffie_hellman(&public);
    if shared.was_contributory() {
        Ok(())
    } else {
        Err(Invalid)
    }
}

/// Rejects the seeds that give no valid P-384 number. The specification says
/// that such a seed is invalid, and the library would stop the program.
fn check_p384_seed(seed: &[u8]) -> Result<()> {
    let mut hash = Shake256::default();
    hash.update(seed);
    let mut expanded = Zeroizing::new([0; MLKEM_SEED + P384_SCALAR]);
    hash.finalize_xof().read(expanded.as_mut_slice());
    let scalar = expanded.last_chunk::<P384_SCALAR>().ok_or(Invalid)?;
    p384::SecretKey::from_slice(scalar)
        .map(drop)
        .map_err(|_| Invalid)
}
