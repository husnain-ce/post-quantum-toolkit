// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::cell::Cell;

use hkdf::Hkdf;
use ml_dsa::{MlDsa65, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use super::*;
use crate::rules::VERSION;

#[path = "../../tests/support/json.rs"]
#[allow(dead_code)]
mod json;

use json::Json;

thread_local! {
    /// Puts a failed self-test in place of the real one, which cannot fail with
    /// a sound library.
    pub(super) static SELF_TEST_FAILS: Cell<bool> = const { Cell::new(false) };
}

fn unhex(text: &str) -> Vec<u8> {
    let digit = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(digit).collect()
}

fn file_key(text: &str) -> FileKey {
    Zeroizing::new(unhex(text).try_into().unwrap())
}

/// Cases 1 and 3 of RFC 5869, appendix A. Case 3 has an empty salt, which is
/// how the format uses HKDF.
#[test]
fn hkdf() {
    let cases = [
        (
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            "",
            "",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ];
    for (salt, info, want) in cases {
        let salt = unhex(salt);
        let salt = (!salt.is_empty()).then_some(salt.as_slice());
        let mut out = [0; 42];
        Hkdf::<Sha256>::new(salt, &[0x0b; 22])
            .expand(&unhex(info), &mut out)
            .unwrap();
        assert_eq!(out.as_slice(), unhex(want));
    }
}

/// The two worked examples of RFC 10073, appendix D. They use a label that this
/// format does not, but the same construction.
#[test]
fn rfc_10073() {
    let body = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    let start = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132";
    let digest = "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
    for (context, middle) in [("", "00"), ("0813061205162623", "080813061205162623")] {
        let got = signature::representative(label, &unhex(context), &body);
        assert_eq!(got, unhex(&[start, middle, digest].concat()));
    }
}

/// Compares the table of the specification with what the libraries make.
#[test]
fn sizes() {
    for (suite, number) in Suite::ALL.into_iter().zip(1..) {
        assert_eq!(suite.number(), number);
        let sizes = suite.sizes();
        let uses = [
            (Use::Encryption, sizes.decryption_seed, sizes.encryption_key),
            (Use::Signing, sizes.signing_seed, sizes.verification_key),
        ];
        for (purpose, seed_size, public_size) in uses {
            let (seed, public) = generate_key(suite, purpose).unwrap();
            assert_eq!((seed.len(), public.len()), (seed_size, public_size));
            assert_eq!(suite.check_public_key(purpose, &public), Ok(()));
            for wrong in [0, seed_size - 1, seed_size + 1] {
                let seed = vec![7; wrong];
                assert_eq!(suite.public_key(purpose, &seed), Err(Invalid), "{suite:?}");
            }
            for wrong in [0, 31, public_size - 1, public_size + 1] {
                let mut public = public.clone();
                public.resize(wrong, 0);
                assert_eq!(suite.check_public_key(purpose, &public), Err(Invalid));
            }
        }
        let (seed, public) = generate_key(suite, Use::Encryption).unwrap();
        let key = new_file_key().unwrap();
        let (enc, wrapped) = suite.wrap(&public, b"info", &key).unwrap();
        assert_eq!((enc.len(), wrapped.len()), (sizes.encapsulation, 48));
        assert_eq!(
            suite.unwrap_key(&seed, b"info", &enc, &wrapped),
            Ok(key.clone())
        );
        assert_eq!(
            suite.unwrap_key(&seed, b"other", &enc, &wrapped),
            Err(Invalid)
        );
        assert_eq!(
            suite.unwrap_key(&seed, b"info", &enc[1..], &wrapped),
            Err(Invalid)
        );

        let (seed, _) = generate_key(suite, Use::Signing).unwrap();
        assert_eq!(suite.sign(&seed, b"").unwrap().len(), sizes.signature);
        assert_eq!(suite.derive(&key, b"").unwrap().0.len(), sizes.tag);
    }
}

/// HPKE takes a file key of any length. The format has one length.
#[test]
fn a_wrapped_key_of_another_length_is_refused() {
    use hpke::{Deserializable, OpModeS, Serializable, aead::AesGcm256, kdf::HkdfSha384, kem};
    let (seed, public) = generate_key(Suite::Pure1024, Use::Encryption).unwrap();
    let public = <kem::MlKem1024 as kem::Kem>::PublicKey::from_bytes(&public).unwrap();
    for (length, good) in [(31, false), (32, true), (33, false)] {
        let (enc, wrapped) = hpke::single_shot_seal::<AesGcm256, HkdfSha384, kem::MlKem1024>(
            &OpModeS::Base,
            &public,
            b"",
            &vec![0; length],
            b"",
        )
        .unwrap();
        let got = Suite::Pure1024.unwrap_key(&seed, b"", &enc.to_bytes(), &wrapped);
        assert_eq!(got.is_ok(), good, "{length} bytes");
    }
}

/// Signs often enough that a missing rule shows: each signature would break it
/// with a chance of one half.
#[test]
fn the_signer_avoids_a_large_s() {
    let mut seed = [0; 80];
    seed[79] = 7;
    let public = Suite::HybridP384.public_key(Use::Signing, &seed).unwrap();
    for _ in 0..64 {
        let signature = Suite::HybridP384.sign(&seed, b"body").unwrap();
        assert_eq!(
            Suite::HybridP384.verify(&public, b"body", &signature),
            Ok(())
        );
    }
}

/// Changes one half of a signature at a time, so that a reader which looks at
/// only one of them does not pass.
#[test]
fn both_halves_of_a_signature_count() {
    for suite in Suite::ALL {
        let (seed, public) = generate_key(suite, Use::Signing).unwrap();
        let signature = suite.sign(&seed, b"body").unwrap();
        assert_eq!(suite.verify(&public, b"body", &signature), Ok(()));
        assert_eq!(suite.verify(&public, b"Body", &signature), Err(Invalid));
        for at in [40, signature.len() - 40] {
            let mut changed = signature.clone();
            changed[at] ^= 1;
            assert_eq!(
                suite.verify(&public, b"body", &changed),
                Err(Invalid),
                "{suite:?} {at}"
            );
        }
        for length in [0, 100, signature.len() - 1] {
            assert_eq!(
                suite.verify(&public, b"body", &signature[..length]),
                Err(Invalid)
            );
        }
        let longer = [signature.as_slice(), &[0]].concat();
        assert_eq!(suite.verify(&public, b"body", &longer), Err(Invalid));
    }
}

#[test]
fn self_test() {
    type Signature = ml_dsa::Signature<MlDsa65>;
    type Key = VerifyingKey<MlDsa65>;
    let sound = |key: &Key, message: &[u8], context: &[u8], signature: &Signature| {
        key.verify_with_context(message, context, signature)
    };
    assert_eq!(signature::check_context(sound), Ok(()));
    let ignores_context = |key: &Key, message: &[u8], _: &[u8], signature: &Signature| {
        key.verify_with_context(message, b"one", signature)
    };
    assert_eq!(signature::check_context(ignores_context), Err(Invalid));
    assert_eq!(signature::check_context(|_, _, _, _| false), Err(Invalid));
}

#[test]
fn a_failed_self_test_stops_signatures() {
    for suite in Suite::ALL {
        let (seed, public) = generate_key(suite, Use::Signing).unwrap();
        let signature = suite.sign(&seed, b"body").unwrap();
        SELF_TEST_FAILS.set(true);
        assert_eq!(suite.sign(&seed, b"body"), Err(Invalid));
        assert_eq!(suite.verify(&public, b"body", &signature), Err(Invalid));
        SELF_TEST_FAILS.set(false);
    }
}

/// The largest X25519 value in its shortest form, and the values above it.
#[test]
fn x25519_values_have_one_form() {
    let (_, mut public) = generate_key(Suite::HybridX25519, Use::Encryption).unwrap();
    let mut check = |low: u8, middle: u8, high: u8| {
        let at = public.len() - 32;
        public[at] = low;
        public[at + 1..at + 31].fill(middle);
        public[at + 31] = high;
        Suite::HybridX25519.check_public_key(Use::Encryption, &public)
    };
    assert_eq!(check(0xec, 0xff, 0x7f), Ok(()));
    assert_eq!(check(0xed, 0xff, 0x7f), Err(Invalid));
    assert_eq!(check(0xff, 0xff, 0x7f), Err(Invalid));
    assert_eq!(check(0xff, 0xfe, 0x7f), Ok(()));
    assert_eq!(check(0, 0, 0x80), Err(Invalid));
}

#[test]
fn derivations() {
    let shared = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/vectors.json");
    let path = std::env::var("HFC_VECTORS").unwrap_or_else(|_| shared.to_owned());
    let vectors = Json::parse(&std::fs::read_to_string(path).unwrap());
    let cases = vectors.field("derive_cases").list();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let suite = Suite::by_name(case.field("suite").text()).unwrap();
        let bytes = |name: &str| unhex(case.field(name).text());
        match case.field("kind").text() {
            "file-keys" => {
                let key = file_key(case.field("file_key").text());
                let (tag, payload_key) = derive::keys(suite, &key, &bytes("header")).unwrap();
                assert_eq!(tag, bytes("tag"));
                assert_eq!(payload_key.as_slice(), bytes("payload_key"));
            }
            "unwrap" => {
                let key = vectors.field("keys").field(case.field("key").text()).text();
                let (public, seed) =
                    crate::keys::parse_secret(key.as_bytes(), Use::Encryption).unwrap();
                let number = suite.number().to_be_bytes();
                let info = [VERSION.as_bytes(), b" recipient", &number, &public.id].concat();
                let got = suite.unwrap_key(&seed, &info, &bytes("enc"), &bytes("wrapped"));
                assert_eq!(got, Ok(file_key(case.field("file_key").text())));
            }
            // The vector gives only the hash of its body. So take a body that
            // we know and swap the digest.
            "signed-message" => {
                let message = signature::message(suite, b"a body");
                let front = message.strip_suffix(Sha512::digest(b"a body").as_slice());
                let got = [front.unwrap(), &bytes("body_sha512")].concat();
                assert_eq!(got, bytes("message"));
            }
            other => panic!("unknown kind {other}"),
        }
    }
}
