//! Writing a sealed index, as docs/index-format.md describes it.

use crate::cipher::IndexCipher;
use crate::error::{Result, SfiError};
use crate::file::{
    ALPHABET_COUNT_TRITS, HEADER_BYTES, LANGUAGE_COUNT_TRITS, LENGTH_TRITS, LETTER_TRITS, MAGIC,
    MAX_TRITS, NONCE_BYTES, VERSION,
};
use crate::index::WordIndex;
use crate::key::MasterKey;
use crate::suite::Suite;
use crate::trits::{pack_trits, width_for, STROKES};
use std::collections::{BTreeMap, BTreeSet};

/// Encrypts an index into the bytes of an `.sfi` file. Each call takes a new
/// random nonce from the operating system, so two files never look alike.
pub fn seal_index(index: &WordIndex, key: &MasterKey, suite: Suite) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| SfiError::NoRandomness)?;
    seal_with_nonce(index, key, suite, &nonce)
}

/// Must never be given the same nonce twice with one key. Tests pin it.
fn seal_with_nonce(
    index: &WordIndex,
    key: &MasterKey,
    suite: Suite,
    nonce: &[u8; NONCE_BYTES],
) -> Result<Vec<u8>> {
    const TOO_LARGE: SfiError = SfiError::InvalidArgument("the index is too large to seal");
    let cipher = IndexCipher::new(key, suite)?;
    let mut strokes = write_stream(index)?;
    let words = u32::try_from(index.len()).map_err(|_| TOO_LARGE)?;
    let trits = u32::try_from(strokes.len()).map_err(|_| TOO_LARGE)?;
    if trits > MAX_TRITS {
        return Err(TOO_LARGE);
    }
    cipher.encrypt(&mut strokes, nonce)?;
    let packed = pack_trits(&strokes)?;

    let mut file = Vec::with_capacity(HEADER_BYTES + packed.len() + suite.tag_bytes());
    file.extend(MAGIC);
    file.extend([VERSION, suite.id()]);
    file.extend(words.to_be_bytes());
    file.extend(trits.to_be_bytes());
    file.extend(nonce);
    file.extend(packed);
    let tag = cipher.tag(&file)?;
    file.extend(tag);
    Ok(file)
}

fn write_stream(index: &WordIndex) -> Result<Vec<u8>> {
    let languages: BTreeSet<&str> = index.language_codes().collect();
    let alphabet: BTreeSet<char> = index.characters().collect();
    if languages.is_empty() || alphabet.is_empty() {
        return Err(SfiError::InvalidArgument(
            "an index needs at least one word",
        ));
    }
    let mut out = Vec::new();
    write(&mut out, languages.len() as u32 - 1, LANGUAGE_COUNT_TRITS);
    for code in &languages {
        write(&mut out, code.len() as u32 - 2, 1);
        for letter in code.bytes() {
            write(&mut out, u32::from(letter) - u32::from(b'a'), LETTER_TRITS);
        }
    }
    write(&mut out, alphabet.len() as u32 - 1, ALPHABET_COUNT_TRITS);
    for &c in &alphabet {
        write(&mut out, c.into(), STROKES);
    }

    let (language_trits, character_trits) = (width_for(languages.len()), width_for(alphabet.len()));
    let language_at: BTreeMap<&str, u32> = languages.into_iter().zip(0..).collect();
    let character_at: BTreeMap<char, u32> = alphabet.into_iter().zip(0..).collect();
    // The file's number for each of the index's letters, looked up once.
    let numbers: Vec<u32> = index
        .characters()
        .filter_map(|c| character_at.get(&c).copied())
        .collect();
    for (language, word) in index.language_codes().zip(index.words()) {
        let language = language_at.get(language).copied().unwrap_or_default();
        write(&mut out, language, language_trits);
        write(&mut out, word.len() as u32 - 1, LENGTH_TRITS);
        for &letter in word {
            let number = numbers.get(usize::from(letter)).copied();
            write(&mut out, number.unwrap_or_default(), character_trits);
        }
    }
    Ok(out)
}

/// Adds a number as exactly `width` trits, most significant first.
fn write(out: &mut Vec<u8>, mut value: u32, width: usize) {
    let start = out.len();
    out.resize(start + width, 0);
    for t in out.iter_mut().skip(start).rev() {
        *t = (value % 3) as u8;
        value /= 3;
    }
    debug_assert_eq!(value, 0);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::{info, open_index};
    use serde_json::Value;

    fn hex(v: &Value) -> Vec<u8> {
        let s = v.as_str().unwrap().as_bytes();
        s.chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// The word list, and the files any builder must make from it.
    fn vectors() -> (Value, MasterKey, WordIndex) {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../tests/build-vectors.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let key = MasterKey::from_bytes(hex(&v["key"]).try_into().unwrap());
        let entries = v["entries"].as_array().unwrap().iter();
        let index =
            WordIndex::build(entries.map(|e| (e[0].as_str().unwrap(), e[1].as_str().unwrap())))
                .unwrap();
        (v, key, index)
    }

    #[test]
    fn files_are_the_same_as_from_any_builder() {
        let (v, key, index) = vectors();
        assert_eq!(index.len() as u64, v["words"].as_u64().unwrap());
        let nonce = hex(&v["nonce"]).try_into().unwrap();
        let files = v["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        for f in files {
            let suite = Suite::from_id(f["suite"].as_u64().unwrap() as u8).unwrap();
            let file = seal_with_nonce(&index, &key, suite, &nonce).unwrap();
            assert!(file == hex(&f["hex"]), "{suite:?}");
        }
    }

    #[test]
    fn sealed_files_open_again_and_never_repeat_a_nonce() {
        let (_, key, index) = vectors();
        for suite in Suite::ALL {
            let file = seal_index(&index, &key, suite).unwrap();
            let again = seal_index(&index, &key, suite).unwrap();
            assert_ne!(file[13..25], again[13..25]);
            assert_ne!(file[25..], again[25..]);
            assert_eq!(info(&file).unwrap().suite, suite);
            let opened = open_index(&file, &key).unwrap();
            for i in 0..=index.len() {
                assert_eq!(opened.entry(i), index.entry(i));
            }
        }
    }

    /// With a limit of every word nothing is skipped, so that ranking is the
    /// full one. Smaller limits must give its start while scoring fewer words.
    #[test]
    fn skipping_blocks_never_changes_a_result() {
        let (v, _, index) = vectors();
        let mut skipped = 0;
        for e in v["entries"].as_array().unwrap().iter().step_by(9) {
            let (word, language) = (e[0].as_str().unwrap(), e[1].as_str().unwrap());
            let (all, scored) = index.search_counted(word, language, 1000).unwrap();
            assert_eq!((all.len(), scored), (index.len(), index.len()));
            for limit in [1, 2, 10, 50, 300, 600] {
                let (found, scored) = index.search_counted(word, language, limit).unwrap();
                assert!(found == all[..limit], "{word} {limit}");
                skipped += index.len() - scored;
            }
        }
        assert!(skipped > 0);
    }

    #[test]
    fn building_refuses_what_a_file_cannot_hold() {
        let build = |entries: &[(&str, &str)]| WordIndex::build(entries.iter().copied());
        let long = "a".repeat(25);
        for entry in [
            ("", "en"),
            ("a b", "en"),
            (&long, "en"),
            ("a", "xx"),
            ("a", "emoji"),
        ] {
            let error = build(&[("fine", "en"), entry]).unwrap_err();
            assert!(matches!(error, SfiError::InvalidArgument(_)), "{entry:?}");
        }
        assert!(build(&[]).is_err());
        // A repeated word is kept once, with the first one's language.
        let index = build(&[("क", "fr"), ("क", "en"), ("क", "fr")]).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(index.entry(0).unwrap().language, "fr");
    }

    /// 65,536 characters fit; one more, here a letter in a second language,
    /// does not.
    #[test]
    fn the_most_characters() {
        let mut entries: Vec<(String, &str)> = ('a'..=char::MAX)
            .map(String::from)
            .filter(|c| crate::word_planes(c, "en").is_ok())
            .map(|c| (c, "en"))
            .take(crate::MAX_ALPHABET)
            .collect();
        assert!(WordIndex::build(entries.clone()).is_ok());
        entries.push(("a".to_owned(), "fr"));
        let error = WordIndex::build(entries).unwrap_err();
        assert!(error.to_string().contains("65,536"), "{error}");
    }

    #[test]
    fn the_smallest_index() {
        let key = MasterKey::from_bytes([1; 32]);
        let index = WordIndex::build([("a", "en")]).unwrap();
        let opened = open_index(&seal_index(&index, &key, Suite::Sha384).unwrap(), &key).unwrap();
        assert_eq!(opened.entry(0).unwrap().word, "a");
    }
}
