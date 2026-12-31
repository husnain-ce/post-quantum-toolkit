// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Every case of the shared test vectors. The cases for the derivations are
//! with the unit tests of the suites.

mod support;

use hybrid_file_crypto::{
    DecryptionKey, EncryptionKey, ErrorKind, OpenOptions, Policy, Result, SigningKey,
    VerificationKey, open,
};
use support::json::Json;
use support::{base64, in_parallel, sha256, vector_file};

/// The suite, the identifier and the public text that a parser finds.
type Parsed = (String, String, String);
type Parser = fn(&str) -> Result<Parsed>;

const PARSERS: [(&str, Parser); 4] = [
    ("public-encryption", |text| {
        let key = EncryptionKey::parse(text)?;
        Ok((key.suite().into(), key.id().to_string(), key.to_string()))
    }),
    ("public-verification", |text| {
        let key = VerificationKey::parse(text)?;
        Ok((key.suite().into(), key.id().to_string(), key.to_string()))
    }),
    ("secret-decryption", |text| {
        let key = DecryptionKey::parse(text)?;
        let public = key.public();
        Ok((
            public.suite().into(),
            public.id().to_string(),
            public.to_string(),
        ))
    }),
    ("secret-signing", |text| {
        let key = SigningKey::parse(text)?;
        let public = key.public();
        Ok((
            public.suite().into(),
            public.id().to_string(),
            public.to_string(),
        ))
    }),
];

#[test]
fn keys() {
    let vectors = vector_file("vectors.json");
    let cases = vectors.field("key_cases").list();
    assert_eq!(cases.len(), 117);
    for case in cases {
        let id = case.field("id").text();
        let text = case.field("text").text();
        let valid = case.field("valid").is_true();
        for (kind, parse) in PARSERS {
            let got = parse(text);
            if !valid || case.field("kind").text() != kind {
                let kind_of_error = got.map_err(|err| err.kind());
                assert_eq!(kind_of_error, Err(ErrorKind::BadKey), "{id} as {kind}");
                continue;
            }
            let (suite, key_id, public) = got.unwrap_or_else(|err| panic!("{id}: {err}"));
            assert_eq!(suite, case.field("suite").text(), "{id}");
            assert_eq!(key_id, case.field("key_id").text(), "{id}");
            if let Some(want) = case.get("public") {
                assert_eq!(public, want.text(), "{id}");
            }
        }
    }
}

#[test]
fn policies() {
    let vectors = vector_file("vectors.json");
    let cases = vectors.field("policy_cases").list();
    assert_eq!(cases.len(), 100);
    for case in cases {
        let id = case.field("id").text();
        let got = Policy::parse(case.field("text").text());
        if !case.field("valid").is_true() {
            assert_eq!(
                got.map_err(|err| err.kind()),
                Err(ErrorKind::BadPolicy),
                "{id}"
            );
            continue;
        }
        let policy = got.unwrap_or_else(|err| panic!("{id}: {err}"));
        assert_eq!(Policy::parse(policy.to_string()), Ok(policy), "{id}");
    }
}

#[test]
fn files() {
    let vectors = vector_file("vectors.json");
    let cases = vectors.field("open_cases").list();
    assert_eq!(cases.len(), 305);
    in_parallel(cases.len(), |i| check_file(&vectors, &cases[i]));
}

fn check_file(vectors: &Json, case: &Json) {
    let id = case.field("id").text();
    let want = case.field("result").text();
    let named = |group: &str, name: &Json| vectors.field(group).field(name.text()).text();

    let policy = Policy::parse(named("policies", case.field("policy"))).unwrap();
    let key = DecryptionKey::parse(named("keys", case.field("key")));
    if want == "bad-key" {
        assert_eq!(key.map(drop).unwrap_err().kind().as_str(), want, "{id}");
        return;
    }
    let key = key.unwrap();
    let signers: Vec<_> = case
        .field("signers")
        .list()
        .iter()
        .map(|name| VerificationKey::parse(named("keys", name)).unwrap())
        .collect();
    let unsigned = |number: &Json| u64::try_from(number.number()).unwrap();
    let got = open(
        base64(case.field("file").text()),
        &OpenOptions {
            trusted_signers: &signers.iter().collect::<Vec<_>>(),
            max_plaintext: case.get("max_plaintext").map(unsigned),
            now: Some(unsigned(case.field("now"))),
            ..OpenOptions::new(&policy, case.field("purpose").text(), &key)
        },
    );
    match got {
        Err(err) => assert_eq!(err.kind().as_str(), want, "{id}: {err}"),
        Ok(opened) => {
            assert_eq!(want, "ok", "{id}");
            let length = case.field("plaintext_length").number();
            assert_eq!(i64::try_from(opened.plaintext.len()), Ok(length), "{id}");
            let sum = case.field("plaintext_sha256").text();
            assert_eq!(sha256(&opened.plaintext), sum, "{id}");
        }
    }
}
