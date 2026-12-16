//! Opening a sealed index: header, tag, decryption, then every field.

use crate::cipher::IndexCipher;
use crate::error::{Corruption, HeaderError, Result, SfiError};
use crate::index::{Builder, WordIndex, MAX_ALPHABET, MAX_WORDS};
use crate::key::MasterKey;
use crate::plane::MAX_WORD_LENGTH;
use crate::suite::Suite;
use crate::trits::{unpack_trits, width_for, TritReader, STROKES};

pub(crate) const MAGIC: &[u8; 3] = b"SFI";
pub(crate) const VERSION: u8 = 3;
pub const NONCE_BYTES: usize = 12;
pub const HEADER_BYTES: usize = 25;
/// Longest stroke stream: about 200 MB of file.
pub const MAX_TRITS: u32 = 1_000_000_000;
/// Check a file's size against this before reading it into memory.
pub const MAX_FILE_BYTES: u64 = HEADER_BYTES as u64 + MAX_TRITS as u64 / 5 + 64;

pub(crate) const LANGUAGE_COUNT_TRITS: usize = 4;
pub(crate) const LETTER_TRITS: usize = 3;
pub(crate) const ALPHABET_COUNT_TRITS: usize = 11;
pub(crate) const LENGTH_TRITS: usize = 3;

/// What anyone can see without the key. [`info`] verifies none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedInfo {
    pub suite: Suite,
    pub words: u32,
    pub trits: u32,
}

struct Parts<'a> {
    info: SealedInfo,
    nonce: [u8; NONCE_BYTES],
    body: &'a [u8],
    /// Everything the tag covers.
    signed: &'a [u8],
    tag: &'a [u8],
}

/// Splits off the first `N` bytes.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>().ok_or(HeaderError::TooShort)?;
    *rest = tail;
    Ok(*head)
}

fn split(file: &[u8]) -> Result<Parts<'_>> {
    if file.len() < HEADER_BYTES {
        return Err(HeaderError::TooShort.into());
    }
    let mut rest = file;
    if take(&mut rest)? != *MAGIC {
        return Err(HeaderError::WrongMagic.into());
    }
    let [version, id] = take(&mut rest)?;
    if version != VERSION {
        return Err(HeaderError::UnsupportedVersion(version).into());
    }
    let suite = Suite::from_id(id).ok_or(HeaderError::UnknownSuite(id))?;
    let words = u32::from_be_bytes(take(&mut rest)?);
    let trits = u32::from_be_bytes(take(&mut rest)?);
    let nonce = take(&mut rest)?;
    if !(1..=MAX_WORDS).contains(&words) {
        return Err(HeaderError::BadWordCount.into());
    }
    if trits > MAX_TRITS {
        return Err(HeaderError::StreamTooLong.into());
    }
    let body_bytes = trits.div_ceil(5) as usize;
    if rest.len() != body_bytes + suite.tag_bytes() {
        return Err(HeaderError::LengthMismatch.into());
    }
    let (body, tag) = rest.split_at(body_bytes);
    let (signed, _) = file.split_at(HEADER_BYTES + body_bytes);
    Ok(Parts {
        info: SealedInfo {
            suite,
            words,
            trits,
        },
        nonce,
        body,
        signed,
        tag,
    })
}

/// Reads the header without a key.
pub fn info(file: &[u8]) -> Result<SealedInfo> {
    split(file).map(|p| p.info)
}

/// Checks the header, then the tag in constant time, and only then decrypts
/// and validates the words.
pub fn open_index(file: &[u8], key: &MasterKey) -> Result<WordIndex> {
    let parts = split(file)?;
    let cipher = IndexCipher::new(key, parts.info.suite)?;
    cipher.verify(parts.signed, parts.tag)?;
    let mut strokes = unpack_trits(parts.body, parts.info.trits as usize)?;
    cipher.decrypt(&mut strokes, &parts.nonce)?;
    read_stream(&strokes, parts.info.words as usize)
}

fn bad<T>(c: Corruption) -> Result<T> {
    Err(SfiError::BadContents(c))
}

/// A good tag proves who wrote the stream, not that it is right.
fn read_stream(plain: &[u8], words: usize) -> Result<WordIndex> {
    let mut input = TritReader::new(plain);
    let languages = read_languages(&mut input)?;
    let alphabet = read_alphabet(&mut input)?;
    let language_trits = width_for(languages.len());
    let character_trits = width_for(alphabet.len());

    // A word takes at least 3 trits, so a false count reserves little.
    let mut index = Builder::new(words.min(plain.len() / LENGTH_TRITS))?;
    let mut word = Vec::with_capacity(MAX_WORD_LENGTH);
    for _ in 0..words {
        let language = languages.get(input.read(language_trits)? as usize);
        let length = input.read(LENGTH_TRITS)? as usize + 1;
        let Some(language) = language else {
            return bad(Corruption::BadLanguageNumber);
        };
        if length > MAX_WORD_LENGTH {
            return bad(Corruption::WordTooLong);
        }
        word.clear();
        for _ in 0..length {
            match alphabet.get(input.read(character_trits)? as usize) {
                Some(&c) => word.push(c),
                None => return bad(Corruption::BadCharacterNumber),
            }
        }
        index.push(&word, language)?;
    }
    if !input.is_finished() {
        return bad(Corruption::StrokesLeftOver);
    }
    index.finish()
}

fn read_languages(input: &mut TritReader<'_>) -> Result<Vec<String>> {
    let count = input.read(LANGUAGE_COUNT_TRITS)? + 1;
    let mut languages: Vec<String> = Vec::new();
    for _ in 0..count {
        let length = input.read(1)? + 2;
        if length > 3 {
            return bad(Corruption::BadLanguageCode);
        }
        let mut code = String::new();
        for _ in 0..length {
            match u8::try_from(input.read(LETTER_TRITS)?) {
                Ok(letter) if letter < 26 => code.push(char::from(b'a' + letter)),
                _ => return bad(Corruption::BadLanguageCode),
            }
        }
        if languages.last().is_some_and(|last| code <= *last) {
            return bad(Corruption::LanguagesNotInOrder);
        }
        languages.push(code);
    }
    Ok(languages)
}

fn read_alphabet(input: &mut TritReader<'_>) -> Result<Vec<char>> {
    let count = input.read(ALPHABET_COUNT_TRITS)? as usize + 1;
    if count > MAX_ALPHABET {
        return bad(Corruption::TooManyCharacters);
    }
    let mut alphabet: Vec<char> = Vec::new();
    for _ in 0..count {
        // `from_u32` refuses surrogates and anything past U+10FFFF.
        match char::from_u32(input.read(STROKES)?) {
            Some(c) if alphabet.last().is_none_or(|&last| c > last) => alphabet.push(c),
            _ => return bad(Corruption::BadCharacterList),
        }
    }
    Ok(alphabet)
}
