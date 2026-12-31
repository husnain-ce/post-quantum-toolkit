// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Files that this library writes, reads back and refuses after a change.

mod support;

use std::collections::HashSet;

use hybrid_file_crypto::{ErrorKind, SUITE_NAMES, open};
use support::{Setup, in_parallel};

const ENCAPSULATIONS: [usize; 3] = [1120, 1665, 1568];
const TAGS: [usize; 3] = [32, 48, 48];

fn each_suite(check: impl Fn(&str, bool)) {
    for suite in SUITE_NAMES {
        for signed in [false, true] {
            check(suite, signed);
        }
    }
}

/// Bytes without a pattern that a mistake could hide behind.
fn random(n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    getrandom::fill(&mut out).unwrap();
    out
}

#[test]
fn round_trip() {
    each_suite(|suite, signed| {
        for recipients in [1, 2, 64] {
            let s = Setup::new(suite, signed, recipients);
            let trusted = s.trusted();
            for size in [0, 1, 65535, 65536, 65537, 200_000] {
                let plaintext = random(size);
                let opened = open(s.seal(&plaintext), &s.open_options(&trusted)).unwrap();
                assert!(opened.plaintext == plaintext, "{suite} {size} bytes");
                let header = opened.header;
                assert_eq!(header.suite, suite);
                assert_eq!(header.purpose, "archive");
                assert_eq!(header.policy_id, s.policy.id());
                assert_eq!(header.signer_id, trusted.first().map(|key| key.id()));
                let mut ids: Vec<_> = s.keys.iter().map(|key| key.public().id()).collect();
                ids.sort();
                assert_eq!(header.recipient_ids, ids);
            }
        }
    });
}

#[test]
fn every_recipient_can_open() {
    let s = Setup::new(SUITE_NAMES[0], false, 5);
    let file = s.seal(b"hello");
    for key in &s.keys {
        let mut options = s.open_options(&[]);
        options.key = key;
        assert_eq!(open(&file, &options).unwrap().plaintext, b"hello");
    }
}

#[test]
fn every_changed_byte_is_refused() {
    each_suite(|suite, signed| {
        let s = Setup::new(suite, signed, 1);
        let trusted = s.trusted();
        let file = s.seal(b"hello");
        in_parallel(file.len(), |i| {
            let mut changed = file.clone();
            changed[i] ^= u8::try_from(1 + i % 255).unwrap();
            assert!(
                open(changed, &s.open_options(&trusted)).is_err(),
                "{suite}: a change of byte {i} was accepted"
            );
        });
    });
}

#[test]
fn every_truncation_is_refused() {
    each_suite(|suite, signed| {
        let s = Setup::new(suite, signed, 1);
        let trusted = s.trusted();
        let file = s.seal(b"hello");
        in_parallel(file.len(), |n| {
            assert!(
                open(&file[..n], &s.open_options(&trusted)).is_err(),
                "{suite}: the first {n} bytes were accepted"
            );
        });
        for longer in [[&file[..], &[0]].concat(), file.repeat(2)] {
            assert!(open(longer, &s.open_options(&trusted)).is_err(), "{suite}");
        }
    });
}

/// Records carry their place, so a file cannot be cut at a record border and
/// two records cannot change places. The changes here keep the structure right.
#[test]
fn moved_and_missing_records_are_refused() {
    const RECORD: usize = 65536 + 28;
    let s = Setup::new(SUITE_NAMES[0], false, 1);
    let file = s.seal(&random(3 * 65536));
    let start = file.len() - 3 * RECORD;
    let (front, records) = file.split_at(start);
    let record = |i: usize| &records[i * RECORD..(i + 1) * RECORD];
    let refused = |parts: &[&[u8]]| {
        let file = [&[front], parts].concat().concat();
        let err = open(file, &s.open_options(&[])).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Failed);
    };
    refused(&[record(1), record(0), record(2)]);
    refused(&[record(0), record(1)]);
    refused(&[record(1), record(2)]);
    refused(&[record(0), record(2)]);
    refused(&[record(0), record(1), record(2), record(2)]);
}

/// Every cryptographic check of the reader gives the same kind and the same
/// words. Signed and unsigned files are both here, because the signature
/// covers all later checks of a signed one.
#[test]
fn failures_do_not_say_what_failed() {
    let mut messages = HashSet::new();
    for (suite, (encapsulation, tag)) in SUITE_NAMES
        .into_iter()
        .zip(ENCAPSULATIONS.into_iter().zip(TAGS))
    {
        let s = Setup::new(suite, false, 1);
        let file = s.seal(b"hello");
        let records = file.len() - 5 - 28;
        let header = records - tag;
        let places = [
            header - 48 - encapsulation, // the encapsulation
            header - 48 - 1,             // its classic half, or its end
            header - 1,                  // the wrapped key
            records - 1,                 // the header tag
            records,                     // the nonce
            file.len() - 17,             // the ciphertext
            file.len() - 1,              // the tag of the record
        ];
        for at in places {
            let mut changed = file.clone();
            changed[at] ^= 1;
            let err = open(changed, &s.open_options(&[])).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Failed, "{suite} {at}: {err}");
            messages.insert(err.to_string());
        }

        let s = Setup::new(suite, true, 1);
        let trusted = s.trusted();
        let mut file = s.seal(b"hello");
        *file.last_mut().unwrap() ^= 1;
        let err = open(file, &s.open_options(&trusted)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Failed, "{suite}: {err}");
        messages.insert(err.to_string());
    }
    assert_eq!(messages.len(), 1, "{messages:?}");
}

/// The nonces, the encapsulations, the wrapped keys and the key streams of 50
/// equal files are all different.
#[test]
fn files_share_no_randomness() {
    const FILES: usize = 50;
    const RECORD: usize = 65536 + 28;
    let s = Setup::new(SUITE_NAMES[0], false, 1);
    let mut seen = HashSet::new();
    for _ in 0..FILES {
        let file = s.seal(&[0; 3 * 65536]);
        let header = file.len() - 32 - 3 * RECORD;
        let wrapped = header - 48;
        seen.insert(file[wrapped - 1120..wrapped].to_vec());
        seen.insert(file[wrapped..header].to_vec());
        for i in 0..3 {
            let at = header + 32 + i * RECORD;
            seen.insert(file[at..at + 12].to_vec());
            // All pieces are zero, so equal ciphertext means an equal key.
            seen.insert(file[at + 12..at + 44].to_vec());
        }
    }
    assert_eq!(seen.len(), FILES * 8);
}

/// The library reserves the memory once. Growing a buffer piece by piece would
/// copy the file again and again, and leave plaintext behind.
#[test]
fn memory_is_reserved_once() {
    let s = Setup::new(SUITE_NAMES[0], true, 1);
    let trusted = s.trusted();
    let plaintext = random(3_000_001);
    let file = s.seal(&plaintext);
    assert!(file.capacity() < file.len() + 1024, "{}", file.capacity());
    let opened = open(&file, &s.open_options(&trusted)).unwrap();
    assert!(opened.plaintext == plaintext);
    assert_eq!(opened.plaintext.capacity(), plaintext.len());
}
