// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reading a file.

use zeroize::Zeroizing;

use super::{
    Header, Secret, bad_argument, check_call, describe, failed, layout, max_file, no_room,
    recipient_info, too_large,
};
use crate::format::{self, Entry, File, MAX_PLAINTEXT, as_u64};
use crate::keys::Public;
use crate::policy::{Claims, Policy};
use crate::rules::{Error, ErrorKind, Result};
use crate::suites::{Suite, same};

/// Everything a reader needs besides the file.
pub(crate) struct ReadRequest<'a> {
    pub(crate) policy: &'a Policy,
    pub(crate) purpose: &'a str,
    pub(crate) key: Secret<'a>,
    pub(crate) trusted: &'a [&'a Public],
    pub(crate) limit: u64,
    pub(crate) now: u64,
}

/// Does step 2 of section 7 and nothing else. It decrypts nothing, so it takes
/// the limit of the format and not the caller's.
pub(crate) fn inspect(file: &[u8]) -> Result<Header> {
    let (suite, f) = parse(file, MAX_PLAINTEXT)?;
    Ok(describe(suite, &f))
}

/// A file that passed the check of its length can still hold too much
/// plaintext, because that check allows for a large header.
fn parse(file: &[u8], limit: u64) -> Result<(Suite, File<'_>)> {
    let f = format::parse(file, layout)?;
    if f.plaintext_length() > limit {
        return Err(too_large(limit));
    }
    // The parser accepts known suites only.
    let suite = Suite::by_number(f.header.suite).ok_or_else(failed)?;
    Ok((suite, f))
}

/// Follows section 7 of the specification, in its order.
pub(crate) fn open(file: &[u8], r: &ReadRequest<'_>) -> Result<(Zeroizing<Vec<u8>>, Header)> {
    check_call(r.now, r.limit)?;
    // A caller who names signers expects a check. Without a signature there is
    // none, and staying silent would mislead.
    let unsigned = r.policy.find(r.purpose).is_ok_and(|rule| !rule.signed);
    if unsigned && !r.trusted.is_empty() {
        return Err(bad_argument(
            "The policy does not sign this purpose, so no signer can be checked. \
             Leave the verification keys out.",
        ));
    }
    if as_u64(file.len()) > max_file(r.limit)? {
        return Err(too_large(r.limit));
    }
    let (suite, f) = parse(file, r.limit)?;
    let claims = Claims {
        suite,
        policy_id: f.header.policy_id,
        policy_version: f.header.policy_version,
        time: f.header.time,
        purpose: f.header.purpose,
        signed: f.header.signer_id.is_some(),
    };
    r.policy.allow(r.purpose, &claims, r.now)?;
    if let Some(signer) = &f.header.signer_id {
        check_signature(suite, &f, signer, r.trusted)?;
    }
    let entry = find_entry(suite, &f, r.key.public)
        .ok_or_else(|| Error::new(ErrorKind::NoKey, "The file was not made for this key."))?;
    let plaintext = decrypt(suite, &f, entry, r.key.seed)?;
    Ok((plaintext, describe(suite, &f)))
}

fn check_signature(
    suite: Suite,
    f: &File<'_>,
    signer: &[u8; 32],
    trusted: &[&Public],
) -> Result<()> {
    let key = trusted
        .iter()
        .find(|key| key.id == *signer && key.suite == suite)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::NotAllowed,
                "The signer of the file is not one of the trusted signers.",
            )
        })?;
    suite
        .verify(&key.bytes, f.body, f.signature)
        .map_err(|_| failed())
}

fn find_entry<'f, 'a>(suite: Suite, f: &'f File<'a>, key: &Public) -> Option<&'f Entry<'a>> {
    f.header
        .entries
        .iter()
        .find(|entry| key.suite == suite && entry.id == key.id)
}

fn decrypt(
    suite: Suite,
    f: &File<'_>,
    entry: &Entry<'_>,
    seed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let info = recipient_info(suite, &entry.id);
    let file_key = suite
        .unwrap_key(seed, &info, entry.enc, entry.wrapped)
        .map_err(|_| failed())?;
    let (tag, cipher) = suite
        .derive(&file_key, f.header_bytes)
        .map_err(|_| failed())?;
    if !same(&tag, f.tag) {
        return Err(failed());
    }
    // Reserving the whole length keeps plaintext from being moved and left
    // behind. After an error the buffer is overwritten.
    let mut plaintext = Zeroizing::new(Vec::new());
    usize::try_from(f.plaintext_length())
        .ok()
        .and_then(|length| plaintext.try_reserve_exact(length).ok())
        .ok_or_else(no_room)?;
    let records = f.records();
    let count = records.len();
    for (record, i) in records.zip(1..) {
        cipher
            .open(&mut plaintext, record, as_u64(i - 1), i == count)
            .map_err(|_| failed())?;
    }
    Ok(plaintext)
}
