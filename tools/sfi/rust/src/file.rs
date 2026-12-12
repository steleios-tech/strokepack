//! Opening a sealed index file (spec §2–§5).

use crate::cipher::SurfaceCipher;
use crate::error::{Corruption, HeaderError, Result, SfiError};
use crate::index::{FlatIndex, MAX_ALPHABET, MAX_WORD_LENGTH};
use crate::key::MasterKey;
use crate::suite::CipherSuite;
use crate::trits::{packed_len, unpack_trits, STROKES};

const MAGIC: &[u8; 3] = b"SFI";
const VERSION: u8 = 2;
/// Nonce length in bytes.
pub const NONCE_BYTES: usize = 12;
/// HMAC-SHA256 tag length in bytes.
pub const TAG_BYTES: usize = 32;
/// Largest word count.
pub const MAX_WORDS: u32 = 5_000_000;
/// Longest possible stroke stream for the limits above.
pub const MAX_TRITS: u64 =
    5 + (MAX_ALPHABET * STROKES) as u64 + MAX_WORDS as u64 * (3 + MAX_WORD_LENGTH as u64 * 5);

/// An opened index with the header facts that are public anyway.
#[derive(Debug, Clone)]
pub struct OpenedIndex {
    pub index: FlatIndex,
    pub language: String,
    pub suite: CipherSuite,
}

fn not_sealed(e: HeaderError) -> SfiError {
    SfiError::NotSealedIndex(e)
}

fn be_u32(bytes: Option<&[u8]>) -> Result<u32> {
    let arr: [u8; 4] = bytes
        .and_then(|b| b.try_into().ok())
        .ok_or(not_sealed(HeaderError::TooShort))?;
    Ok(u32::from_be_bytes(arr))
}

/// Header checks, then the tag (constant time), then decrypt and validate
/// in memory. Nothing is decrypted unless the tag is good.
pub fn open_index(data: &[u8], key: &MasterKey) -> Result<OpenedIndex> {
    if data.len() < 6 || data.get(..3) != Some(MAGIC.as_slice()) {
        return Err(not_sealed(HeaderError::WrongMagic));
    }
    let byte = |i: usize| {
        data.get(i)
            .copied()
            .ok_or(not_sealed(HeaderError::TooShort))
    };
    let version = byte(3)?;
    if version != VERSION {
        return Err(not_sealed(HeaderError::UnknownVersion(version)));
    }
    let suite_id = byte(4)?;
    let suite =
        CipherSuite::from_id(suite_id).ok_or(not_sealed(HeaderError::UnknownSuite(suite_id)))?;
    let lang_len = usize::from(byte(5)?);
    let header = 6 + lang_len + 8 + NONCE_BYTES;
    if data.len() < header + TAG_BYTES {
        return Err(not_sealed(HeaderError::TooShort));
    }
    let lang = data
        .get(6..6 + lang_len)
        .ok_or(not_sealed(HeaderError::TooShort))?;
    if !(2..=3).contains(&lang_len) || !lang.iter().all(u8::is_ascii_lowercase) {
        return Err(not_sealed(HeaderError::BadLanguage));
    }
    let at = 6 + lang_len;
    let words = be_u32(data.get(at..at + 4))?;
    let trits = be_u32(data.get(at + 4..at + 8))?;
    if !(1..=MAX_WORDS).contains(&words) {
        return Err(not_sealed(HeaderError::BadWordCount));
    }
    if u64::from(trits) > MAX_TRITS {
        return Err(not_sealed(HeaderError::StreamTooLong));
    }
    let trits = usize::try_from(trits).map_err(|_| not_sealed(HeaderError::StreamTooLong))?;
    if data.len() != header + packed_len(trits) + TAG_BYTES {
        return Err(not_sealed(HeaderError::LengthMismatch));
    }
    let nonce: [u8; NONCE_BYTES] = data
        .get(at + 8..header)
        .and_then(|b| b.try_into().ok())
        .ok_or(not_sealed(HeaderError::TooShort))?;
    let body_end = data.len() - TAG_BYTES;
    let (signed, tag) = data.split_at(body_end);

    let cipher = SurfaceCipher::new(key, suite)?;
    cipher.verify(signed, tag)?;

    let ciphertext = signed
        .get(header..)
        .ok_or(not_sealed(HeaderError::TooShort))?;
    let mut plain = unpack_trits(ciphertext, trits)?;
    cipher.decrypt(&mut plain, &nonce)?;
    let index = decode_stream(&plain, words)?;
    Ok(OpenedIndex {
        index,
        language: lang.iter().map(|&b| char::from(b)).collect(),
        suite,
    })
}

/// Reads fixed-width base-3 numbers from the plain stroke stream.
struct TritReader<'a> {
    trits: &'a [u8],
    pos: usize,
}

impl TritReader<'_> {
    fn read(&mut self, width: usize) -> Result<u32> {
        let end = self.pos.checked_add(width);
        let group = end
            .and_then(|e| self.trits.get(self.pos..e))
            .ok_or(SfiError::Damaged(Corruption::StreamEndsEarly))?;
        self.pos += width;
        Ok(group.iter().fold(0u32, |v, &t| v * 3 + u32::from(t)))
    }
}

/// Spec §3: alphabet, then words; no trailing trits; full validation.
fn decode_stream(plain: &[u8], words: u32) -> Result<FlatIndex> {
    let mut r = TritReader {
        trits: plain,
        pos: 0,
    };
    let size = r.read(5)? as usize + 1;
    let mut alphabet = Vec::with_capacity(size);
    for _ in 0..size {
        alphabet.push(r.read(STROKES)?);
    }
    // Each word needs at least 8 trits, so a lying count fails early here
    // instead of reserving memory it cannot fill.
    let mut out = Vec::with_capacity((words as usize).min(plain.len() / 8));
    for _ in 0..words {
        let n = r.read(3)? as usize + 1;
        if n > MAX_WORD_LENGTH {
            return Err(SfiError::Damaged(Corruption::WordTooLong));
        }
        let mut w = Vec::with_capacity(n);
        for _ in 0..n {
            let p = r.read(5)?;
            if p as usize >= size {
                return Err(SfiError::Damaged(Corruption::PositionBeyondAlphabet));
            }
            w.push(p as u8);
        }
        out.push(w);
    }
    if r.pos != plain.len() {
        return Err(SfiError::Damaged(Corruption::TrailingStrokes));
    }
    FlatIndex::new(alphabet, out)
}
