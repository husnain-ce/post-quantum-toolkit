// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Turns bytes into fields and fields into bytes. This module holds no secret
//! and calls no cryptography, so a mistake in here cannot leak a key.

use crate::rules::{Error, ErrorKind, Result, valid_number, valid_purpose};

const MAGIC: &[u8] = b"HFC";
const WRAPPED_SIZE: usize = 48;

/// The plaintext in every record but the last.
pub(crate) const PIECE_SIZE: usize = 65536;
/// The nonce and the tag of a record.
pub(crate) const RECORD_OVERHEAD: usize = 12 + 16;
const FULL_RECORD: usize = PIECE_SIZE + RECORD_OVERHEAD;

const MAX_RECORDS: usize = 65536;
pub(crate) const MAX_RECIPIENTS: usize = 64;

/// The most that a file can hold.
pub(crate) const MAX_PLAINTEXT: u64 = 1 << 32;

/// Covers the header and the signature in the limit on a file.
const HEADROOM: u64 = 131_072;

const CUT_SHORT: &str = "The file ends too early. It may be damaged or cut short.";

/// The lengths that depend on the suite.
#[derive(Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) encapsulation: usize,
    pub(crate) tag: usize,
    pub(crate) signature: usize,
}

/// One entry of the header.
pub(crate) struct Entry<'a> {
    pub(crate) id: [u8; 32],
    pub(crate) enc: &'a [u8],
    pub(crate) wrapped: &'a [u8],
}

/// The fields before the tag. A file is signed if it names a signer.
pub(crate) struct Header<'a> {
    pub(crate) suite: u16,
    pub(crate) policy_id: [u8; 32],
    pub(crate) policy_version: u64,
    pub(crate) time: u64,
    pub(crate) purpose: &'a str,
    pub(crate) signer_id: Option<[u8; 32]>,
    pub(crate) entries: Vec<Entry<'a>>,
}

/// A file cut into its parts. Nothing is copied.
pub(crate) struct File<'a> {
    pub(crate) header: Header<'a>,
    pub(crate) header_bytes: &'a [u8],
    pub(crate) tag: &'a [u8],
    /// The records one after the other. [`File::records`] cuts them.
    records: &'a [u8],
    /// Everything that a signature covers.
    pub(crate) body: &'a [u8],
    pub(crate) signature: &'a [u8],
}

impl<'a> File<'a> {
    /// Every record but the last is full, so the length alone fixes the cuts.
    pub(crate) fn records(&self) -> impl ExactSizeIterator<Item = &'a [u8]> + use<'a> {
        self.records.chunks(FULL_RECORD)
    }

    /// Follows from the records alone.
    pub(crate) fn plaintext_length(&self) -> u64 {
        let overhead = self.records().len().saturating_mul(RECORD_OVERHEAD);
        as_u64(self.records.len().saturating_sub(overhead))
    }
}

/// A slice is never longer than an `u64` can say.
pub(crate) fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The number of records for a plaintext. An empty one has one.
pub(crate) fn pieces(plaintext: u64) -> u64 {
    plaintext.div_ceil(as_u64(PIECE_SIZE)).max(1)
}

/// The longest file that a reader with this limit looks at, or nothing if no
/// reader may have the limit.
pub(crate) fn max_file(plaintext_limit: u64) -> Option<u64> {
    (plaintext_limit <= MAX_PLAINTEXT)
        .then(|| plaintext_limit + as_u64(RECORD_OVERHEAD) * pieces(plaintext_limit) + HEADROOM)
}

/// Writes the header. The caller has checked the fields.
pub(crate) fn header_bytes(h: &Header<'_>) -> Result<Vec<u8>> {
    // Neither can happen after those checks. A wrong length would shift every
    // field behind it, so it must not pass silently.
    let too_long = |_| Error::new(ErrorKind::BadArgument, "A field of the header is too long.");
    let purpose_length = u8::try_from(h.purpose.len()).map_err(too_long)?;
    let count = u16::try_from(h.entries.len()).map_err(too_long)?;

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(0);
    out.extend_from_slice(&h.suite.to_be_bytes());
    out.extend_from_slice(&h.policy_id);
    out.extend_from_slice(&h.policy_version.to_be_bytes());
    out.extend_from_slice(&h.time.to_be_bytes());
    out.push(purpose_length);
    out.extend_from_slice(h.purpose.as_bytes());
    out.push(u8::from(h.signer_id.is_some()));
    out.extend_from_slice(h.signer_id.as_ref().map_or(&[], |id| id.as_slice()));
    out.extend_from_slice(&count.to_be_bytes());
    for entry in &h.entries {
        out.extend_from_slice(&entry.id);
        out.extend_from_slice(entry.enc);
        out.extend_from_slice(entry.wrapped);
    }
    Ok(out)
}

/// Reads from the front of a slice. A short read gives an error.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(n).ok_or_else(cut_short)?;
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.rest.split_first_chunk().ok_or_else(cut_short)?;
        self.rest = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }
}

/// Reads the structure of a file. `layouts` tells the lengths for a suite
/// number, or nothing if there is no such suite.
pub(crate) fn parse<'a>(
    file: &'a [u8],
    layouts: impl Fn(u16) -> Option<Layout>,
) -> Result<File<'a>> {
    let mut c = Cursor { rest: file };
    if c.take(MAGIC.len()).ok() != Some(MAGIC) {
        return Err(bad("This is not an HFC file."));
    }
    if c.u8().ok() != Some(0) {
        return Err(bad(
            "This version of the format is not known. A later release may read it.",
        ));
    }
    let known = c.u16().ok().and_then(|n| Some((n, layouts(n)?)));
    let (suite, layout) =
        known.ok_or_else(|| bad("The file names a suite that does not exist."))?;
    let mut header = parse_fields(&mut c, suite)?;
    header.entries = parse_entries(&mut c, layout.encapsulation)?;
    let (header_bytes, _) = file
        .split_at_checked(file.len() - c.rest.len())
        .ok_or_else(cut_short)?;
    let tag = c.take(layout.tag)?;

    let signature_size = header.signer_id.map_or(0, |_| layout.signature);
    let cut = |b: &'a [u8]| {
        b.len()
            .checked_sub(signature_size)
            .and_then(|at| b.split_at_checked(at))
            .ok_or_else(cut_short)
    };
    let (records, signature) = cut(c.rest)?;
    let (body, _) = cut(file)?;
    check_records(records.len())?;
    Ok(File {
        header,
        header_bytes,
        tag,
        records,
        body,
        signature,
    })
}

/// Everything between the suite and the list of recipients.
fn parse_fields<'a>(c: &mut Cursor<'a>, suite: u16) -> Result<Header<'a>> {
    let policy_id = c.array()?;
    let policy_version = c.u64()?;
    let time = c.u64()?;
    let length = c.u8()?;
    let purpose = c.take(usize::from(length))?;
    let signed = c.u8()?;
    if !valid_number(policy_version) || !valid_number(time) {
        return Err(bad(
            "The policy version or the time in the file is out of range.",
        ));
    }
    let purpose = std::str::from_utf8(purpose)
        .ok()
        .filter(|name| valid_purpose(name.as_bytes()))
        .ok_or_else(|| bad("The purpose in the file is not a valid name."))?;
    let signer_id = match signed {
        0 => None,
        1 => Some(c.array()?),
        _ => {
            return Err(bad("The file does not say clearly whether it is signed."));
        }
    };
    Ok(Header {
        suite,
        policy_id,
        policy_version,
        time,
        purpose,
        signer_id,
        entries: Vec::new(),
    })
}

fn parse_entries<'a>(c: &mut Cursor<'a>, encapsulation: usize) -> Result<Vec<Entry<'a>>> {
    let count = usize::from(c.u16()?);
    if !(1..=MAX_RECIPIENTS).contains(&count) {
        return Err(bad(
            "A file has 1 to 64 recipients, and this one has another number.",
        ));
    }
    let mut entries: Vec<Entry<'a>> = Vec::with_capacity(count);
    for _ in 0..count {
        let entry = Entry {
            id: c.array()?,
            enc: c.take(encapsulation)?,
            wrapped: c.take(WRAPPED_SIZE)?,
        };
        if entries.last().is_some_and(|before| before.id >= entry.id) {
            return Err(bad("The recipients in the file are not in rising order."));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// All records but the last are full. The last holds at least one byte, unless
/// it is the only one.
fn check_records(size: usize) -> Result<()> {
    let count = size.div_ceil(FULL_RECORD);
    if count > MAX_RECORDS {
        return Err(bad("The file has more records than the format allows."));
    }
    let last = size - count.saturating_sub(1) * FULL_RECORD;
    if last < RECORD_OVERHEAD || (count > 1 && last == RECORD_OVERHEAD) {
        return Err(cut_short());
    }
    Ok(())
}

fn cut_short() -> Error {
    bad(CUT_SHORT)
}

fn bad(message: &str) -> Error {
    Error::new(ErrorKind::BadFile, message)
}
