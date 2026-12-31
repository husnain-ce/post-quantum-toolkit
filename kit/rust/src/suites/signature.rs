// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ML-DSA next to a classic signature, as in RFC 10073, and ML-DSA alone. The
//! ML-DSA part comes first in keys and signatures.

use std::sync::OnceLock;

use ed25519_dalek::Signer as _;
use getrandom::SysRng;
use ml_dsa::{ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Seed, VerifyingKey};
use p384::ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use sha2::{Digest, Sha384, Sha512};
use zeroize::Zeroizing;

use super::{Invalid, Result, Suite, random};
use crate::rules::VERSION;

pub(super) const MLDSA_SEED: usize = 32;
/// The lengths of a public key and of a signature.
pub(super) const MLDSA65: (usize, usize) = (1952, 3309);
pub(super) const MLDSA87: (usize, usize) = (2592, 4627);
const P384_POINT: usize = 97;
const UNCOMPRESSED: u8 = 4;

const LABEL_ED25519: &str = "COMPSIG-MLDSA65-Ed25519-SHA512";
const LABEL_P384: &str = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// What a signature is for. RFC 10073 calls it the context.
fn context() -> String {
    format!("{VERSION} file")
}

pub(super) fn public_key(suite: Suite, seed: &[u8]) -> Result<Vec<u8>> {
    let (first, second) = split_seed(suite, seed)?;
    let (mut public, classic) = match suite {
        Suite::HybridX25519 => (mldsa_public::<MlDsa65>(first), ed25519_public(second)?),
        Suite::HybridP384 => (mldsa_public::<MlDsa87>(first), p384_public(second)?),
        Suite::Pure1024 => (mldsa_public::<MlDsa87>(first), Vec::new()),
    };
    public.extend_from_slice(&classic);
    Ok(public)
}

/// The specification lists no other check for ML-DSA and Ed25519 than the
/// length. An Ed25519 key that is no point fails at every signature.
pub(super) fn check_public_key(suite: Suite, public: &[u8]) -> Result<()> {
    if public.len() != suite.sizes().verification_key {
        return Err(Invalid);
    }
    match suite {
        Suite::HybridP384 => p384_key(public.last_chunk::<P384_POINT>().ok_or(Invalid)?).map(drop),
        Suite::HybridX25519 | Suite::Pure1024 => Ok(()),
    }
}

pub(super) fn sign(suite: Suite, seed: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    let message = message(suite, body);
    let context = mldsa_context(suite);
    let (first, second) = split_seed(suite, seed)?;
    let (mut signature, classic) = match suite {
        Suite::HybridX25519 => (
            mldsa_sign::<MlDsa65>(first, &message, &context)?,
            ed25519_sign(second, &message)?,
        ),
        Suite::HybridP384 => (
            mldsa_sign::<MlDsa87>(first, &message, &context)?,
            p384_sign(second, &message)?,
        ),
        Suite::Pure1024 => (
            mldsa_sign::<MlDsa87>(first, &message, &context)?,
            Vec::new(),
        ),
    };
    signature.extend_from_slice(&classic);
    Ok(signature)
}

pub(super) fn verify(suite: Suite, public: &[u8], body: &[u8], signature: &[u8]) -> Result<()> {
    let message = message(suite, body);
    let context = mldsa_context(suite);
    // Both halves are always checked, so the time does not tell which failed.
    let (first, second) = match suite {
        Suite::HybridX25519 => {
            let (key, classic_key) = public.split_at_checked(MLDSA65.0).ok_or(Invalid)?;
            let (sig, classic_sig) = signature.split_at_checked(MLDSA65.1).ok_or(Invalid)?;
            (
                mldsa_verify::<MlDsa65>(key, &message, sig, &context),
                ed25519_verify(classic_key, &message, classic_sig),
            )
        }
        Suite::HybridP384 => {
            let (key, classic_key) = public.split_at_checked(MLDSA87.0).ok_or(Invalid)?;
            let (sig, classic_sig) = signature.split_at_checked(MLDSA87.1).ok_or(Invalid)?;
            (
                mldsa_verify::<MlDsa87>(key, &message, sig, &context),
                p384_verify(classic_key, &message, classic_sig),
            )
        }
        Suite::Pure1024 => (
            mldsa_verify::<MlDsa87>(public, &message, signature, &context),
            Ok(()),
        ),
    };
    first.and(second)
}

/// Checks the length here, because the P-384 library fills up a short number.
fn split_seed(suite: Suite, seed: &[u8]) -> Result<(&Seed, &[u8])> {
    if seed.len() != suite.sizes().signing_seed {
        return Err(Invalid);
    }
    let (first, second) = seed.split_first_chunk::<MLDSA_SEED>().ok_or(Invalid)?;
    Ok((first.into(), second))
}

/// The text that is signed instead of the file.
pub(super) fn message(suite: Suite, body: &[u8]) -> Vec<u8> {
    match suite {
        Suite::HybridX25519 => representative(LABEL_ED25519, context().as_bytes(), body),
        Suite::HybridP384 => representative(LABEL_P384, context().as_bytes(), body),
        Suite::Pure1024 => [VERSION.as_bytes(), b" pure-1024", &Sha512::digest(body)].concat(),
    }
}

/// M' of RFC 10073, section 2.2. Both halves sign it.
pub(super) fn representative(label: &str, context: &[u8], body: &[u8]) -> Vec<u8> {
    // The contexts are constants and far below 256 bytes.
    let length = u8::try_from(context.len()).unwrap_or(u8::MAX);
    [
        b"CompositeAlgorithmSignatures2025",
        label.as_bytes(),
        &[length],
        context,
        &Sha512::digest(body),
    ]
    .concat()
}

fn mldsa_context(suite: Suite) -> String {
    match suite {
        Suite::HybridX25519 => LABEL_ED25519.to_owned(),
        Suite::HybridP384 => LABEL_P384.to_owned(),
        Suite::Pure1024 => context(),
    }
}

fn mldsa_public<P: MlDsaParams>(seed: &Seed) -> Vec<u8> {
    ExpandedSigningKey::<P>::from_seed(seed)
        .verifying_key()
        .encode()
        .to_vec()
}

fn mldsa_sign<P: MlDsaParams>(seed: &Seed, message: &[u8], context: &str) -> Result<Vec<u8>> {
    self_test()?;
    ExpandedSigningKey::<P>::from_seed(seed)
        .sign_randomized(message, context.as_bytes(), &mut SysRng)
        .map(|signature| signature.encode().to_vec())
        .map_err(|_| Invalid)
}

fn mldsa_verify<P: MlDsaParams>(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &str,
) -> Result<()> {
    self_test()?;
    let key = VerifyingKey::<P>::decode(public.try_into().map_err(|_| Invalid)?);
    let signature = ml_dsa::Signature::<P>::try_from(signature).map_err(|_| Invalid)?;
    if key.verify_with_context(message, context.as_bytes(), &signature) {
        Ok(())
    } else {
        Err(Invalid)
    }
}

/// Runs once. A library that ignored the context would accept a signature made
/// for another purpose, and nothing else here would notice.
fn self_test() -> Result<()> {
    #[cfg(test)]
    if super::tests::SELF_TEST_FAILS.get() {
        return Err(Invalid);
    }
    static RESULT: OnceLock<Result<()>> = OnceLock::new();
    *RESULT.get_or_init(|| {
        check_context(|key, message, context, signature| {
            key.verify_with_context(message, context, signature)
        })
    })
}

/// The verification call that the self-test looks at.
pub(super) fn check_context(
    verify: impl Fn(&VerifyingKey<MlDsa65>, &[u8], &[u8], &ml_dsa::Signature<MlDsa65>) -> bool,
) -> Result<()> {
    let mut seed = Zeroizing::new([0; MLDSA_SEED]);
    random(seed.as_mut_slice())?;
    let key = ExpandedSigningKey::<MlDsa65>::from_seed((&*seed).into());
    let public = key.verifying_key();
    let message = b"self-test";
    let signature = key
        .sign_randomized(message, b"one", &mut SysRng)
        .map_err(|_| Invalid)?;
    if verify(&public, message, b"one", &signature) && !verify(&public, message, b"two", &signature)
    {
        Ok(())
    } else {
        Err(Invalid)
    }
}

fn ed25519_key(seed: &[u8]) -> Result<ed25519_dalek::SigningKey> {
    ed25519_dalek::SigningKey::try_from(seed).map_err(|_| Invalid)
}

fn ed25519_public(seed: &[u8]) -> Result<Vec<u8>> {
    Ok(ed25519_key(seed)?.verifying_key().to_bytes().to_vec())
}

fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    Ok(ed25519_key(seed)?.sign(message).to_bytes().to_vec())
}

fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use ed25519_dalek::Verifier as _;
    let key = ed25519_dalek::VerifyingKey::try_from(public).map_err(|_| Invalid)?;
    let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| Invalid)?;
    key.verify(message, &signature).map_err(|_| Invalid)
}

/// Takes the uncompressed form only. The library would also read others.
fn p384_key(public: &[u8]) -> Result<p384::ecdsa::VerifyingKey> {
    if public.len() != P384_POINT || public.first() != Some(&UNCOMPRESSED) {
        return Err(Invalid);
    }
    p384::ecdsa::VerifyingKey::from_sec1_bytes(public).map_err(|_| Invalid)
}

fn p384_public(seed: &[u8]) -> Result<Vec<u8>> {
    let key = p384::ecdsa::SigningKey::from_slice(seed).map_err(|_| Invalid)?;
    Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
}

fn p384_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let key = p384::ecdsa::SigningKey::from_slice(seed).map_err(|_| Invalid)?;
    let digest = Sha384::digest(message);
    loop {
        let signature: p384::ecdsa::Signature = key
            .sign_prehash_with_rng(&mut SysRng, &digest)
            .map_err(|_| Invalid)?;
        // About half of all signatures have a large s. The reader refuses
        // those, so draw again.
        if has_small_s(&signature) {
            return Ok(signature.to_bytes().to_vec());
        }
    }
}

/// Whether s is at most (n - 1) / 2, where n is the order of the group.
fn has_small_s(signature: &p384::ecdsa::Signature) -> bool {
    signature.normalize_s() == *signature
}

fn p384_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let key = p384_key(public)?;
    let signature = p384::ecdsa::Signature::from_slice(signature).map_err(|_| Invalid)?;
    if !has_small_s(&signature) {
        return Err(Invalid);
    }
    key.verify_prehash(&Sha384::digest(message), &signature)
        .map_err(|_| Invalid)
}
