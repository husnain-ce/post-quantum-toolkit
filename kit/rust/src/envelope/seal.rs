// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Writing a file.

use super::{
    Secret, bad_argument, check_call, failed_to_write, no_room, recipient_info, too_large,
};
use crate::format::{self, Entry, Header, MAX_RECIPIENTS, PIECE_SIZE, RECORD_OVERHEAD, as_u64};
use crate::keys::Public;
use crate::policy::Policy;
use crate::rules::{Error, ErrorKind, Result};
use crate::suites::{self, FileKey, Suite};

/// Everything a writer needs besides the plaintext.
pub(crate) struct WriteRequest<'a> {
    pub(crate) policy: &'a Policy,
    pub(crate) purpose: &'a str,
    pub(crate) recipients: Vec<&'a Public>,
    pub(crate) signer: Option<Secret<'a>>,
    pub(crate) limit: u64,
    pub(crate) now: u64,
}

/// Follows section 5 of the specification.
pub(crate) fn seal(plaintext: &[u8], r: WriteRequest<'_>) -> Result<Vec<u8>> {
    check_call(r.now, r.limit)?;
    if !(1..=MAX_RECIPIENTS).contains(&r.recipients.len()) {
        return Err(bad_argument("Give 1 to 64 encryption keys."));
    }
    let rule = r.policy.find(r.purpose)?;
    let suite = rule.write;
    let recipients = sort_recipients(r.recipients, suite)?;
    check_signer(r.signer.as_ref(), suite, rule.signed)?;
    if as_u64(plaintext.len()) > r.limit {
        return Err(too_large(r.limit));
    }

    let file_key = suites::new_file_key().map_err(|_| failed_to_write())?;
    let wrapped = recipients
        .iter()
        .map(|key| suite.wrap(&key.bytes, &recipient_info(suite, &key.id), &file_key))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| {
            // The keys were checked when they were read, so what is left is a
            // key whose X25519 result is all zero.
            Error::new(
                ErrorKind::Failed,
                "The file key could not be encrypted for one of the recipients. \
                 Ask for another key.",
            )
        })?;
    let header = Header {
        suite: suite.number(),
        policy_id: r.policy.id,
        policy_version: r.policy.version,
        time: r.now,
        purpose: r.purpose,
        signer_id: r.signer.map(|signer| signer.public.id),
        entries: recipients
            .iter()
            .zip(&wrapped)
            .map(|(key, (enc, wrapped))| Entry {
                id: key.id,
                enc,
                wrapped,
            })
            .collect(),
    };
    finish(plaintext, &header, suite, &file_key, r.signer)
}

/// Writes the bytes. It reserves the whole file at once, so the time stays in
/// proportion to the size.
fn finish(
    plaintext: &[u8],
    header: &Header<'_>,
    suite: Suite,
    file_key: &FileKey,
    signer: Option<Secret<'_>>,
) -> Result<Vec<u8>> {
    let mut out = format::header_bytes(header)?;
    let (tag, cipher) = suite
        .derive(file_key, &out)
        .map_err(|_| failed_to_write())?;
    let count = plaintext.len().div_ceil(PIECE_SIZE).max(1);
    // On a 32-bit system the plaintext may fit in memory while the file does
    // not.
    let more = plaintext
        .len()
        .checked_add(count * RECORD_OVERHEAD + tag.len() + suite.sizes().signature)
        .ok_or_else(no_room)?;
    out.try_reserve_exact(more).map_err(|_| no_room())?;
    out.extend_from_slice(&tag);
    let mut rest = plaintext;
    for i in 1..=count {
        let (piece, after) = rest.split_at_checked(PIECE_SIZE).unwrap_or((rest, &[]));
        cipher
            .seal(&mut out, piece, as_u64(i - 1), i == count)
            .map_err(|_| failed_to_write())?;
        rest = after;
    }
    if let Some(signer) = signer {
        let signature = suite
            .sign(signer.seed, &out)
            .map_err(|_| failed_to_write())?;
        out.extend_from_slice(&signature);
    }
    Ok(out)
}

fn sort_recipients(mut keys: Vec<&Public>, suite: Suite) -> Result<Vec<&Public>> {
    if keys.iter().any(|key| key.suite != suite) {
        return Err(other_suite("An encryption", suite));
    }
    keys.sort_unstable_by_key(|key| key.id);
    let count = keys.len();
    keys.dedup_by_key(|key| key.id);
    if keys.len() != count {
        return Err(bad_argument("The same encryption key was given twice."));
    }
    Ok(keys)
}

fn check_signer(signer: Option<&Secret<'_>>, suite: Suite, wanted: bool) -> Result<()> {
    match (signer, wanted) {
        (None, true) => Err(bad_argument(
            "The policy asks for a signature. Give a signing key.",
        )),
        (Some(_), false) => Err(bad_argument(
            "The policy does not sign this purpose. Leave the signing key out.",
        )),
        (Some(signer), true) if signer.public.suite != suite => {
            Err(other_suite("The signing", suite))
        }
        _ => Ok(()),
    }
}

fn other_suite(which: &str, suite: Suite) -> Error {
    bad_argument(&format!(
        "{which} key belongs to another suite than the one this purpose writes: {}.",
        suite.name()
    ))
}
