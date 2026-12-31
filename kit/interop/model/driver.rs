// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keeps the batch in memory and opens one file at a time in input order.
//! Built as an example of kit/rust, so that it uses the public library alone.

use std::collections::BTreeMap;
use std::io::Read;

use base64ct::{Base64, Encoding};
use hybrid_file_crypto::{DecryptionKey, ErrorKind, OpenOptions, Policy, VerificationKey, open};
use sha2::{Digest, Sha256};

#[path = "../../rust/tests/support/json.rs"]
#[allow(dead_code)]
mod json;

use json::Json;

struct Batch {
    files: Vec<Vec<u8>>,
    policies: Vec<Policy>,
    keys: BTreeMap<String, DecryptionKey>,
    trusted: BTreeMap<String, VerificationKey>,
}

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("a batch");
    let input = Json::parse(&text);
    let list = |name: &str| input.field(name).list().iter().map(Json::text);
    let keys = |name: &str| input.field(name).object().iter();
    let batch = Batch {
        files: list("files")
            .map(|data| Base64::decode_vec(data).expect("base64"))
            .collect(),
        policies: list("policies")
            .map(|text| Policy::parse(text).expect("a policy"))
            .collect(),
        keys: keys("decrypt")
            .map(|(name, key)| {
                (
                    name.clone(),
                    DecryptionKey::parse(key.text()).expect("a key"),
                )
            })
            .collect(),
        trusted: keys("verify")
            .map(|(name, key)| {
                (
                    name.clone(),
                    VerificationKey::parse(key.text()).expect("a key"),
                )
            })
            .collect(),
    };
    let answers: String = input
        .field("calls")
        .list()
        .iter()
        .map(|call| run(&batch, call) + "\n")
        .collect();
    print!("{answers}");
}

fn run(batch: &Batch, call: &Json) -> String {
    let number = |name: &str| u64::try_from(call.field(name).number()).expect("a natural number");
    let index = |name: &str| usize::try_from(number(name)).expect("an index");
    let signer = match call.field("trust").text() {
        "" => None,
        name => Some(&batch.trusted[name]),
    };
    let result = open(
        &batch.files[index("file")],
        &OpenOptions {
            trusted_signers: signer.as_slice(),
            now: Some(number("now")),
            max_plaintext: Some(number("limit")),
            ..OpenOptions::new(
                &batch.policies[index("policy")],
                call.field("purpose").text(),
                &batch.keys[call.field("key").text()],
            )
        },
    );
    let opened = match result {
        Ok(opened) => opened,
        Err(err) if err.kind() == ErrorKind::Failed => {
            return format!("failed {}", digest(err.message().as_bytes()));
        }
        Err(err) => return err.kind().to_string(),
    };
    let h = opened.header;
    let signer = h
        .signer_id
        .map_or_else(|| "-".to_owned(), |id| id.to_string());
    let recipients: Vec<_> = h.recipient_ids.iter().map(ToString::to_string).collect();
    format!(
        "ok {} {} {} {} {} {} {} {signer} {}",
        opened.plaintext.len(),
        digest(&opened.plaintext),
        h.suite,
        h.policy_id,
        h.policy_version,
        h.time,
        h.purpose,
        recipients.join(",")
    )
}

fn digest(data: &[u8]) -> String {
    let sum = Sha256::digest(data);
    sum.iter().map(|byte| format!("{byte:02x}")).collect()
}
