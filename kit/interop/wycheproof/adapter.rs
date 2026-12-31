// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Answers the questions of check.py with the packages under the Rust library.
//! Like Go's program it calls them directly. The rules that the library adds
//! around them are tested by the shared vectors.

use std::error::Error;
use std::io::{BufWriter, Write as _};

use aes_gcm::aead::AeadInOut as _;
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce, Tag};
use hkdf::Hkdf;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::{Deserializable, Kem, OpModeR, single_shot_open};
use ml_dsa::{ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, VerifyingKey};
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
use sha2::{Digest as _, Sha256, Sha384};

type Answer = Result<Vec<u8>, Box<dyn Error>>;

/// One line of input: a flat object whose texts need no escapes.
struct Question<'a>(&'a str);

impl<'a> Question<'a> {
    fn text(&self, name: &str) -> &'a str {
        let key = format!("\"{name}\": ");
        let Some((_, rest)) = self.0.split_once(&key) else {
            panic!("no {name} in {}", self.0);
        };
        match rest.strip_prefix('"') {
            Some(rest) => rest.split('"').next().unwrap_or_default(),
            None => rest
                .trim_end_matches('}')
                .split(',')
                .next()
                .unwrap_or_default(),
        }
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        let text = self.text(name);
        assert!(text.len().is_multiple_of(2), "half a byte in {name}");
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
            .collect()
    }
}

macro_rules! mlkem {
    ($q:expr, $op:expr, $secret:ty, $public:ty) => {{
        match $op {
            "mlkem-check" => {
                <$public>::new(&$q.bytes("public").as_slice().try_into()?)
                    .map_err(|_| "public key")?;
                Ok(Vec::new())
            }
            op => {
                let seed = ml_kem::Seed::try_from($q.bytes("seed").as_slice())?;
                let secret = <$secret>::from_seed(seed);
                if op == "mlkem-public" {
                    return Ok(secret.encapsulation_key().to_bytes().to_vec());
                }
                let ciphertext = $q.bytes("ciphertext");
                Ok(secret
                    .decapsulate(&ciphertext.as_slice().try_into()?)
                    .to_vec())
            }
        }
    }};
}

fn answer(q: &Question) -> Answer {
    match q.text("op") {
        op @ ("mlkem-public" | "mlkem-check" | "mlkem-open") => match q.text("set") {
            "768" => mlkem!(
                q,
                op,
                ml_kem::DecapsulationKey768,
                ml_kem::EncapsulationKey768
            ),
            _ => mlkem!(
                q,
                op,
                ml_kem::DecapsulationKey1024,
                ml_kem::EncapsulationKey1024
            ),
        },
        "hpke-open" => hpke_open::<hpke::kem::MlKem1024>(q),
        "mldsa-public" => match q.text("set") {
            "65" => mldsa_public::<MlDsa65>(q),
            _ => mldsa_public::<MlDsa87>(q),
        },
        "mldsa-verify" => match q.text("set") {
            "65" => mldsa_verify::<MlDsa65>(q),
            _ => mldsa_verify::<MlDsa87>(q),
        },
        "ed25519-verify" => {
            use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
            let key = VerifyingKey::try_from(q.bytes("public").as_slice())?;
            let signature = Signature::from_slice(&q.bytes("signature"))?;
            key.verify(&q.bytes("message"), &signature)?;
            Ok(Vec::new())
        }
        "p384-verify" => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&q.bytes("public"))?;
            let signature = p384::ecdsa::Signature::from_slice(&q.bytes("signature"))?;
            key.verify_prehash(&Sha384::digest(q.bytes("message")), &signature)?;
            Ok(Vec::new())
        }
        "p384-agree" => {
            let key = p384::SecretKey::from_slice(&q.bytes("key"))?;
            let public = p384::PublicKey::from_sec1_bytes(&q.bytes("public"))?;
            let shared = p384::ecdh::diffie_hellman(key.to_nonzero_scalar(), public.as_affine());
            Ok(shared.raw_secret_bytes().to_vec())
        }
        "x25519-agree" => {
            let key: [u8; 32] = q.bytes("key").as_slice().try_into()?;
            let public: [u8; 32] = q.bytes("public").as_slice().try_into()?;
            let shared = x25519_dalek::StaticSecret::from(key).diffie_hellman(&public.into());
            if !shared.was_contributory() {
                return Err("the secret is zero".into());
            }
            Ok(shared.to_bytes().to_vec())
        }
        "hkdf" => {
            let (key, salt, info) = (q.bytes("key"), q.bytes("salt"), q.bytes("info"));
            let mut out = vec![0; q.text("size").parse()?];
            match q.text("set") {
                "256" => Hkdf::<Sha256>::new(Some(&salt), &key).expand(&info, &mut out),
                _ => Hkdf::<Sha384>::new(Some(&salt), &key).expand(&info, &mut out),
            }
            .map_err(|_| "length")?;
            Ok(out)
        }
        "gcm-open" => {
            let cipher = Aes256Gcm::new_from_slice(&q.bytes("key"))?;
            let nonce = Nonce::try_from(q.bytes("nonce").as_slice())?;
            let (mut text, associated) = (q.bytes("ciphertext"), q.bytes("associated"));
            let tag = Tag::try_from(text.split_off(text.len() - 16).as_slice())?;
            cipher
                .decrypt_inout_detached(&nonce, &associated, text.as_mut_slice().into(), &tag)
                .map_err(|_| "tag")?;
            Ok(text)
        }
        op => panic!("unknown question {op}"),
    }
}

fn hpke_open<K: Kem>(q: &Question) -> Answer {
    let secret = K::PrivateKey::from_bytes(&q.bytes("seed")).map_err(|_| "seed")?;
    let enc = K::EncappedKey::from_bytes(&q.bytes("enc")).map_err(|_| "enc")?;
    single_shot_open::<AesGcm256, HkdfSha384, K>(
        &OpModeR::Base,
        &secret,
        &enc,
        &q.bytes("info"),
        &q.bytes("ciphertext"),
        &q.bytes("associated"),
    )
    .map_err(|_| "ciphertext".into())
}

fn mldsa_public<P: MlDsaParams>(q: &Question) -> Answer {
    let seed = ml_dsa::Seed::try_from(q.bytes("seed").as_slice())?;
    let key = ExpandedSigningKey::<P>::from_seed(&seed).verifying_key();
    Ok(key.encode().to_vec())
}

fn mldsa_verify<P: MlDsaParams>(q: &Question) -> Answer {
    let key = VerifyingKey::<P>::decode(q.bytes("public").as_slice().try_into()?);
    let signature = ml_dsa::Signature::<P>::try_from(q.bytes("signature").as_slice())?;
    if key.verify_with_context(&q.bytes("message"), &q.bytes("context"), &signature) {
        Ok(Vec::new())
    } else {
        Err("signature".into())
    }
}

fn main() -> std::io::Result<()> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    for line in std::io::stdin().lines() {
        match answer(&Question(&line?)) {
            Ok(bytes) => {
                write!(out, "ok ")?;
                for byte in bytes {
                    write!(out, "{byte:02x}")?;
                }
                writeln!(out)?;
            }
            Err(_) => writeln!(out, "refused")?,
        }
    }
    out.flush()
}
