// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Each request is independent. Only the current file and its reply need space.
//! Built as an example of kit/rust, so that it uses the public library alone.

use std::io::{BufRead, Write};

use base64ct::{Base64, Encoding};
use hybrid_file_crypto::{
    DecryptionKey, EncryptionKey, Id, OpenOptions, Policy, SealOptions, SigningKey,
    VerificationKey, open, seal,
};
use sha2::{Digest, Sha256};

#[path = "../../rust/tests/support/json.rs"]
#[allow(dead_code)]
mod json;

use json::Json;

type Answer = Result<String, String>;

fn main() {
    let mut out = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let request = Json::parse(&line.expect("a request in UTF-8"));
        let (Ok(answer) | Err(answer)) = run(&request);
        writeln!(out, "{answer}").expect("somebody reads the answers");
    }
}

fn run(r: &Json) -> Answer {
    let text = |name: &str| r.field(name).text();
    if text("op") == "key" {
        return check_key(text("text"), text("public"));
    }
    if text("op") == "policy" {
        return Policy::parse(text("text"))
            .map(|_| "ok".into())
            .map_err(kind);
    }
    let policy = Policy::parse(text("policy")).map_err(kind)?;
    let file = Base64::decode_vec(text("file")).expect("base64");
    match text("op") {
        "seal" => {
            let recipients = all(r.field("recipients"), |key| EncryptionKey::parse(key))?;
            let signing_key = match text("sign") {
                "" => None,
                key => Some(SigningKey::parse(key).map_err(kind)?),
            };
            let sealed = seal(
                file,
                &SealOptions {
                    recipients: &recipients.iter().collect::<Vec<_>>(),
                    signing_key: signing_key.as_ref(),
                    now: Some(number(r, "now")?),
                    ..SealOptions::new(&policy, text("purpose"))
                },
            );
            Ok(format!(
                "sealed {}",
                Base64::encode_string(&sealed.map_err(kind)?)
            ))
        }
        "open" => {
            let key = DecryptionKey::parse(text("key")).map_err(kind)?;
            let signers = all(r.field("signers"), |key| VerificationKey::parse(key))?;
            let opened = open(
                file,
                &OpenOptions {
                    trusted_signers: &signers.iter().collect::<Vec<_>>(),
                    now: Some(number(r, "now")?),
                    max_plaintext: Some(number(r, "limit")?),
                    ..OpenOptions::new(&policy, text("purpose"), &key)
                },
            );
            let plaintext = opened.map_err(kind)?.plaintext;
            let sum = Sha256::digest(&plaintext);
            let sum: String = sum.iter().map(|byte| format!("{byte:02x}")).collect();
            Ok(format!("ok {} {sum}", plaintext.len()))
        }
        other => panic!("unknown request {other}"),
    }
}

/// The input need not have a readable kind. Give each typed parser a turn.
fn check_key(text: &str, public: &str) -> Answer {
    let answer = |kind: &str, suite: &str, id: Id| Ok(format!("ok {kind} {suite} {id}"));
    if let Ok(key) = EncryptionKey::parse(text) {
        return answer("public-encryption", key.suite(), key.id());
    }
    if let Ok(key) = VerificationKey::parse(text) {
        return answer("public-verification", key.suite(), key.id());
    }
    if let Ok(key) = DecryptionKey::parse(text) {
        let half = key.public();
        if half.to_string() != public {
            return Ok("ok different-public".into());
        }
        return answer("secret-decryption", half.suite(), half.id());
    }
    let key = SigningKey::parse(text).map_err(kind)?;
    let half = key.public();
    if half.to_string() != public {
        return Ok("ok different-public".into());
    }
    answer("secret-signing", half.suite(), half.id())
}

fn all<T>(
    list: &Json,
    parse: impl Fn(&str) -> hybrid_file_crypto::Result<T>,
) -> Result<Vec<T>, String> {
    list.list()
        .iter()
        .map(|key| parse(key.text()).map_err(kind))
        .collect()
}

/// The types of the library have no room for a number below zero. The others
/// call it a bad argument.
fn number(r: &Json, name: &str) -> Result<u64, String> {
    u64::try_from(r.field(name).number()).map_err(|_| "bad-argument".into())
}

fn kind(err: hybrid_file_crypto::Error) -> String {
    err.kind().to_string()
}
