// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The public calls: arguments, limits, keys, policies and what they print.

mod support;

use std::collections::HashSet;

use hybrid_file_crypto::{
    DEFAULT_MAX_PLAINTEXT, DecryptionKey, EncryptionKey, ErrorKind, HYBRID_P384, HYBRID_X25519,
    OpenOptions, PURE_1024, Policy, Result, SUITE_NAMES, SealOptions, SigningKey, VerificationKey,
    file_limit, inspect, open, seal,
};
use support::{Setup, hex, key_bytes, key_text, vector_file};

const LAST_SECOND: u64 = 253_402_300_799;

fn kind<T>(result: Result<T>) -> &'static str {
    result.map_or_else(|err| err.kind().as_str(), |_| "ok")
}

#[test]
fn seal_errors_come_in_the_order_of_the_specification() {
    let rows = vector_file("seal-errors.json");
    let rows = rows.list();
    assert_eq!(rows.len(), 126);
    let base = Setup::new(PURE_1024, true, 65);
    let other = Setup::new(HYBRID_X25519, true, 1);
    let unsigned = Setup::new(PURE_1024, false, 1);
    let mut checked = 0;
    for row in rows {
        let row: Vec<_> = row.list().iter().map(|cell| cell.text()).collect();
        let [first, second, want] = row[..] else {
            panic!("a row with {} cells", row.len());
        };
        // The types rule these out: there is no missing policy, no empty key
        // and no limit below zero.
        let impossible = ["policy", "bad-recipient", "bad-signer", "limit-low"];
        if impossible.contains(&first) || impossible.contains(&second) {
            continue;
        }
        checked += 1;
        let has = |fault: &str| first == fault || second == fault;
        let mut recipients = base.recipients();
        if !has("many") {
            recipients.truncate(1);
        }
        let mut options = base.seal_options(&[]);
        options.max_plaintext = Some(1);
        if has("extra") {
            options.policy = &unsigned.policy;
        }
        for fault in [first, second] {
            match fault {
                "time-low" => options.now = Some(0),
                "time-high" => options.now = Some(LAST_SECOND + 1),
                "limit-high" => options.max_plaintext = Some((1 << 32) + 1),
                "none" => recipients.clear(),
                "purpose" => options.purpose = "unknown",
                "recipient-suite" => recipients[0] = other.keys[0].public(),
                "duplicate" => recipients.push(recipients[0]),
                "missing" => options.signing_key = None,
                "signer-suite" => options.signing_key = other.signer.as_ref(),
                "many" | "extra" | "size" | "" => {}
                unknown => panic!("an unknown fault {unknown}"),
            }
        }
        options.recipients = &recipients;
        let content: &[u8] = if has("size") { b"ab" } else { b"a" };
        assert_eq!(kind(seal(content, &options)), want, "{row:?}");
    }
    assert_eq!(checked, 72);
}

#[test]
fn seal_limits() {
    let s = Setup::new(HYBRID_X25519, false, 1);
    let recipients = s.recipients();
    let try_with = |limit: Option<u64>, now: Option<u64>, content: &[u8]| {
        let mut options = s.seal_options(&recipients);
        options.max_plaintext = limit;
        options.now = now;
        kind(seal(content, &options))
    };
    assert_eq!(try_with(Some(5), None, b"hello"), "ok");
    assert_eq!(try_with(Some(4), None, b"hello"), "too-large");
    assert_eq!(try_with(Some(0), None, b""), "ok");
    assert_eq!(try_with(Some(0), None, b"a"), "too-large");
    assert_eq!(try_with(Some(1 << 32), None, b"a"), "ok");
    assert_eq!(try_with(Some(u64::MAX), None, b"a"), "bad-argument");
    assert_eq!(try_with(None, Some(1), b"a"), "ok");
    assert_eq!(try_with(None, Some(LAST_SECOND), b"a"), "ok");
    assert_eq!(try_with(None, Some(1 << 53), b"a"), "bad-argument");
}

#[test]
fn open_refuses_wrong_calls() {
    let s = Setup::new(HYBRID_X25519, true, 1);
    let trusted = s.trusted();
    let file = s.seal(b"hello");
    let try_with = |edit: &dyn Fn(&mut OpenOptions)| {
        let mut options = s.open_options(&trusted);
        edit(&mut options);
        kind(open(&file, &options))
    };
    assert_eq!(try_with(&|_| {}), "ok");
    assert_eq!(try_with(&|o| o.now = Some(0)), "bad-argument");
    assert_eq!(try_with(&|o| o.now = Some(LAST_SECOND + 1)), "bad-argument");
    // With milliseconds, a file from the future would look old.
    assert_eq!(
        try_with(&|o| o.now = Some(1_800_000_000_000)),
        "bad-argument"
    );
    assert_eq!(
        try_with(&|o| o.max_plaintext = Some((1 << 32) + 1)),
        "bad-argument"
    );
    assert_eq!(try_with(&|o| o.max_plaintext = Some(4)), "too-large");
    assert_eq!(try_with(&|o| o.max_plaintext = Some(5)), "ok");
    assert_eq!(try_with(&|o| o.max_plaintext = Some(0)), "too-large");
    assert_eq!(try_with(&|o| o.purpose = "other"), "not-allowed");
    assert_eq!(try_with(&|o| o.trusted_signers = &[]), "not-allowed");

    let plain = Setup::new(HYBRID_X25519, false, 1);
    let file = plain.seal(b"hello");
    assert_eq!(
        kind(open(&file, &plain.open_options(&trusted))),
        "bad-argument"
    );
    let mut options = plain.open_options(&[]);
    options.key = &s.keys[0];
    assert_eq!(kind(open(&file, &options)), "no-key");
}

/// A file over the limit is refused by its length, before anything reads it.
#[test]
fn the_length_of_a_file_comes_first() {
    let s = Setup::new(HYBRID_X25519, false, 1);
    let mut options = s.open_options(&[]);
    options.max_plaintext = Some(1);
    let limit = usize::try_from(file_limit(Some(1)).unwrap()).unwrap();
    assert_eq!(kind(open(vec![0; limit], &options)), "bad-file");
    assert_eq!(kind(open(vec![0; limit + 1], &options)), "too-large");
}

#[test]
fn file_limits() {
    let limit = |n| file_limit(n).map_err(|err| err.kind());
    assert_eq!(limit(None), Ok(DEFAULT_MAX_PLAINTEXT + 28 * 4096 + 131_072));
    assert_eq!(limit(Some(0)), Ok(28 + 131_072));
    assert_eq!(limit(Some(65536)), Ok(65536 + 28 + 131_072));
    assert_eq!(limit(Some(65537)), Ok(65537 + 56 + 131_072));
    assert_eq!(limit(Some(1 << 32)), Ok((1 << 32) + 28 * 65536 + 131_072));
    assert_eq!(limit(Some((1 << 32) + 1)), Err(ErrorKind::BadArgument));
    assert_eq!(limit(Some(u64::MAX)), Err(ErrorKind::BadArgument));
}

#[test]
fn inspect_needs_no_key() {
    let s = Setup::new(HYBRID_P384, true, 2);
    let recipients = s.recipients();
    let mut options = s.seal_options(&recipients);
    options.now = Some(1_800_000_000);
    let file = seal(b"", &options).unwrap();
    let header = inspect(&file).unwrap();
    assert_eq!(header.suite, HYBRID_P384);
    assert_eq!(header.purpose, "archive");
    assert_eq!(header.time, 1_800_000_000);
    assert_eq!(
        (header.policy_id, header.policy_version),
        (s.policy.id(), 1)
    );
    assert_eq!(header.signer_id, Some(s.trusted()[0].id()));
    assert_eq!(header.recipient_ids.len(), 2);
    assert_eq!(kind(inspect(&file[..40])), "bad-file");
    assert_eq!(kind(inspect(b"")), "bad-file");
}

/// Without `now`, the time in a file is the time of the clock.
#[test]
fn the_clock_is_the_default() {
    let seconds = || {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        since.unwrap().as_secs()
    };
    let s = Setup::new(HYBRID_X25519, false, 1);
    let before = seconds();
    let time = inspect(s.seal(b"")).unwrap().time;
    assert!((before..=seconds()).contains(&time));

    let recipients = s.recipients();
    let mut options = s.seal_options(&recipients);
    options.now = Some(seconds() + 3600);
    let file = seal(b"", &options).unwrap();
    assert_eq!(kind(open(file, &s.open_options(&[]))), "not-allowed");
}

/// Prints keys, options and errors in every way that the language has.
#[test]
fn secrets_stay_hidden() {
    for suite in SUITE_NAMES {
        let decryption = DecryptionKey::generate(suite).unwrap();
        let signing = SigningKey::generate(suite).unwrap();
        let policy = Policy::new("archive", suite, true).unwrap();
        let mut seal_options = SealOptions::new(&policy, "archive");
        seal_options.signing_key = Some(&signing);
        let open_options = OpenOptions::new(&policy, "archive", &decryption);

        let mut out = format!("{decryption} {decryption:?} {decryption:#?} {signing} {signing:?}");
        out += &format!("{signing:#?} {seal_options:?} {open_options:?} {open_options:#?}");
        // A secret key in the wrong place, a cut one and one with a typing
        // mistake.
        let text = decryption.secret_text();
        let typo = text.replace("hfc0", "hfc1");
        for err in [
            SigningKey::parse(&*text).map(drop),
            EncryptionKey::parse(&*text).map(drop),
            DecryptionKey::parse(&text[..text.len() - 1]).map(drop),
            DecryptionKey::parse(typo).map(drop),
            DecryptionKey::parse(format!("{}\n{}", *text, *text)).map(drop),
            Policy::parse(&*text).map(drop),
            VerificationKey::parse(&*signing.secret_text()).map(drop),
        ] {
            let err = err.unwrap_err();
            out += &format!("{err} {err:?} {err:#?}");
        }

        assert!(out.contains(&format!("hfc0.secret-decryption.{suite}.[hidden]")));
        assert!(out.contains(&format!("hfc0.secret-signing.{suite}.[hidden]")));
        for text in [text, signing.secret_text()] {
            let encoded = text.rsplit('.').next().unwrap();
            let raw = &key_bytes(&text)[..8];
            let decimal = format!("{raw:?}");
            for form in [&encoded[..12], &hex(raw), decimal.trim_matches(['[', ']'])] {
                assert!(
                    !out.to_lowercase().contains(&form.to_lowercase()),
                    "{suite}"
                );
            }
        }
    }
}

#[test]
fn an_opened_file_does_not_print_its_plaintext() {
    let s = Setup::new(PURE_1024, false, 1);
    let opened = open(s.seal(b"private content"), &s.open_options(&[])).unwrap();
    assert_eq!(opened.plaintext, b"private content");
    for text in [format!("{opened:?}"), format!("{opened:#?}")] {
        assert!(text.contains("[hidden]") && text.contains("archive"));
        assert!(!text.contains("private") && !text.contains(&format!("{:?}", b"private")[1..20]));
    }
}

#[test]
fn key_text_comes_back() {
    for suite in SUITE_NAMES {
        let decryption = DecryptionKey::generate(suite).unwrap();
        let again = DecryptionKey::parse(&*decryption.secret_text()).unwrap();
        assert_eq!(again.secret_text(), decryption.secret_text());
        assert_eq!(again.public(), decryption.public());
        let public = EncryptionKey::parse(decryption.public().to_string());
        assert_eq!(public.as_ref(), Ok(decryption.public()));

        let signing = SigningKey::generate(suite).unwrap();
        let again = SigningKey::parse(&*signing.secret_text()).unwrap();
        assert_eq!(again.secret_text(), signing.secret_text());
        assert_eq!(again.public(), signing.public());
        let public = VerificationKey::parse(signing.public().to_string());
        assert_eq!(public.as_ref(), Ok(signing.public()));

        let other = DecryptionKey::generate(suite).unwrap();
        assert_ne!(other.public().id(), decryption.public().id());
    }
    assert_eq!(kind(DecryptionKey::generate("rsa")), "bad-argument");
    assert_eq!(kind(SigningKey::generate("")), "bad-argument");
}

/// This key passes every check on its form, but its exchange always gives zero.
#[test]
fn a_zero_x25519_key_fails() {
    let s = Setup::new(HYBRID_X25519, false, 2);
    let mut key = key_bytes(&s.keys[0].public().to_string());
    let at = key.len() - 32;
    key[at..].fill(0);
    let zero = EncryptionKey::parse(key_text("public-encryption", HYBRID_X25519, &key)).unwrap();
    let recipients = [s.keys[1].public(), &zero];
    let err = seal(b"", &s.seal_options(&recipients)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Failed);
    assert!(err.message().contains("Ask for another key"));
}

#[test]
fn policies() {
    let signed = Policy::new("archive", PURE_1024, true).unwrap();
    let unsigned = Policy::new("archive", PURE_1024, false).unwrap();
    assert!(signed.signs_any() && !unsigned.signs_any());
    assert_ne!(signed.id(), unsigned.id());
    assert_eq!(signed.version(), 1);
    assert_eq!(
        kind(Policy::new("Not a name", PURE_1024, true)),
        "bad-argument"
    );
    assert_eq!(kind(Policy::new("archive", "rsa", true)), "bad-argument");

    let more = "purpose mail write=pure-1024 read=pure-1024 signed=no min-version=1\n";
    let both = Policy::parse(signed.to_string() + more).unwrap();
    assert_eq!(both.requires_signature("archive"), Ok(true));
    assert_eq!(both.requires_signature("mail"), Ok(false));
    assert_eq!(kind(both.requires_signature("missing")), "not-allowed");
    assert_eq!(both.to_string(), signed.to_string() + more);
}

#[test]
fn text_must_be_utf8_even_in_comments() {
    let s = Setup::new(HYBRID_X25519, false, 1);
    let with_comment = |text: &str| [b"# \xff\n", text.as_bytes()].concat();
    let policy = with_comment(&s.policy.to_string());
    assert_eq!(kind(Policy::parse(policy)), "bad-policy");
    let key = with_comment(&s.keys[0].secret_text());
    assert_eq!(kind(DecryptionKey::parse(key)), "bad-key");
}

#[test]
fn every_kind_has_its_own_code() {
    let kinds = [
        (ErrorKind::TooLarge, "too-large"),
        (ErrorKind::BadFile, "bad-file"),
        (ErrorKind::NotAllowed, "not-allowed"),
        (ErrorKind::NoKey, "no-key"),
        (ErrorKind::Failed, "failed"),
        (ErrorKind::BadKey, "bad-key"),
        (ErrorKind::BadPolicy, "bad-policy"),
        (ErrorKind::BadArgument, "bad-argument"),
    ];
    let codes: HashSet<_> = kinds.iter().map(|(kind, _)| kind.to_string()).collect();
    assert_eq!(codes.len(), kinds.len());
    assert!(kinds.iter().all(|(kind, code)| kind.as_str() == *code));
}

/// Changes a few random bytes of good input, many times. Any answer is fine as
/// long as there is one.
#[test]
fn no_input_stops_a_parser() {
    let s = Setup::new(HYBRID_X25519, true, 3);
    let file = s.seal(b"hello");
    let key = s.keys[0].secret_text();
    let public = s.trusted()[0].to_string();
    let policy = s.policy.to_string();
    support::in_parallel(4, |_| {
        for _ in 0..5000 {
            let changed = |good: &[u8]| {
                let mut draw = [0_u8; 16];
                getrandom::fill(&mut draw).unwrap();
                let mut data = good.to_vec();
                for change in draw[..12].chunks(4) {
                    // Half of the changes hit the first 200 bytes, where the
                    // lengths and the counts are.
                    let reach = if change[3] > 127 { data.len() } else { 200 };
                    let at = usize::from(change[0]) << 8 | usize::from(change[1]);
                    let at = at % reach.min(data.len());
                    data[at] = change[2];
                }
                if draw[12] > 200 {
                    data.truncate(usize::from(draw[13]) * data.len() / 255);
                }
                data
            };
            let _ = inspect(changed(&file));
            let _ = DecryptionKey::parse(changed(key.as_bytes()));
            let _ = VerificationKey::parse(changed(public.as_bytes()));
            let _ = Policy::parse(changed(policy.as_bytes()));
        }
    });
}
