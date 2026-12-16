//! Everything that must be refused: keys, headers, changed files, files
//! signed with the right key but with bad contents, and bad queries.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use sfi::{
    info, open_index, parse_key_file, Corruption, HeaderError, IndexCipher, MasterKey, SfiError,
    Suite, MAX_TRITS, MAX_WORDS,
};

const HEX64: &str = "07070707070707070707070707070707070707070707070707070707070707ab";

fn test_key() -> MasterKey {
    MasterKey::from_bytes([9; 32])
}

/// "a" and "ab" in English.
fn sample(suite: Suite) -> Vec<u8> {
    Stream::start("en", &[97, 98])
        .push(0, 3)
        .push(0, 1)
        .push(1, 3)
        .push(0, 1)
        .push(1, 1)
        .seal(&test_key(), suite, 2)
}

#[test]
fn key_files() {
    let mut want = [7u8; 32];
    want[31] = 0xab;
    for text in [
        HEX64.to_owned(),
        HEX64.to_uppercase(),
        format!("{HEX64}\n"),
        format!("{HEX64}\r\n"),
    ] {
        let key = parse_key_file(text.as_bytes()).unwrap();
        assert_eq!(key.as_bytes(), &want, "{text:?}");
    }
    for text in [
        String::new(),
        HEX64[1..].to_owned(),
        format!("{HEX64}0"),
        format!("{HEX64}\n\n"),
        format!("{HEX64}\r"),
        format!(" {HEX64}"),
        format!("0x{HEX64}"),
        format!("\u{FEFF}{HEX64}"),
        format!("{}g", &HEX64[1..]),
        format!("{}\u{430}", &HEX64[2..]), // Cyrillic, 2 bytes
        format!("{HEX64}\n{}", " ".repeat(100)),
    ] {
        let err = parse_key_file(text.as_bytes()).unwrap_err();
        assert_eq!(err, SfiError::KeyFile, "{text:?}");
    }
}

#[test]
fn keys_are_never_printed() {
    let key = test_key();
    assert_eq!(format!("{key:?}"), "MasterKey(<redacted>)");
    let cipher = IndexCipher::new(&key, Suite::Sha384).unwrap();
    assert_eq!(format!("{cipher:?}"), "IndexCipher { suite: Sha384, .. }");
}

#[test]
fn any_changed_bit_is_refused() {
    for suite in Suite::ALL {
        let file = sample(suite);
        assert_eq!(open_index(&file, &test_key()).unwrap().len(), 2);
        for i in 0..file.len() * 8 {
            let mut changed = file.clone();
            changed[i / 8] ^= 1 << (i % 8);
            let err = open_index(&changed, &test_key()).unwrap_err();
            // Never BadContents: nothing may be decrypted before the tag.
            assert!(
                matches!(
                    err,
                    SfiError::NotSealedIndex(_) | SfiError::WrongKeyOrDamaged
                ),
                "{suite:?} bit {i}: {err:?}"
            );
        }
    }
}

#[test]
fn any_other_length_is_refused() {
    for suite in Suite::ALL {
        let mut file = sample(suite);
        for n in 0..file.len() {
            assert!(open_index(&file[..n], &test_key()).is_err(), "{n}");
        }
        file.push(0);
        assert!(open_index(&file, &test_key()).is_err());
    }
}

#[test]
fn wrong_key_and_damage_look_the_same() {
    let file = sample(Suite::Sha384);
    let wrong = open_index(&file, &MasterKey::from_bytes([8; 32])).unwrap_err();
    let mut damaged = file.clone();
    damaged[30] ^= 1;
    assert_eq!(open_index(&damaged, &test_key()).unwrap_err(), wrong);
    assert_eq!(wrong.to_string(), "wrong key or damaged index file");
    // The other suite, padded so that only its tag can fail.
    let mut relabelled = file;
    relabelled[4] = 4;
    relabelled.extend([0; 16]);
    assert_eq!(open_index(&relabelled, &test_key()).unwrap_err(), wrong);
}

#[test]
fn bad_headers() {
    let file = sample(Suite::Sha384);
    let check = |at: usize, bytes: &[u8], want: HeaderError| {
        let mut bad = file.clone();
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        let want = SfiError::NotSealedIndex(want);
        assert_eq!(info(&bad).unwrap_err(), want);
        assert_eq!(open_index(&bad, &test_key()).unwrap_err(), want);
    };
    check(0, b"sfi", HeaderError::WrongMagic);
    for v in [0, 1, 2, 4, 255] {
        check(3, &[v], HeaderError::UnsupportedVersion(v));
    }
    for s in [0, 1, 2, 5, 255] {
        check(4, &[s], HeaderError::UnknownSuite(s));
    }
    for words in [0, MAX_WORDS + 1, u32::MAX] {
        check(5, &words.to_be_bytes(), HeaderError::BadWordCount);
    }
    for trits in [MAX_TRITS + 1, u32::MAX] {
        check(9, &trits.to_be_bytes(), HeaderError::StreamTooLong);
    }
    for trits in [0, 1000, MAX_TRITS] {
        check(9, &trits.to_be_bytes(), HeaderError::LengthMismatch);
    }
    let short = info(&file[..24]).unwrap_err();
    assert_eq!(short.to_string(), "not a sealed index: too short");
}

#[test]
fn signed_files_with_bad_contents() {
    use Corruption::*;
    let empty = Stream::default;
    let a = || Stream::start("en", &[97]);
    let cases: Vec<(Corruption, u32, Stream)> = vec![
        (EndsEarly, 1, empty()),
        (EndsEarly, 2, a().push(0, 3)),
        (EndsEarly, MAX_WORDS, a().push(0, 3)),
        (UnknownLanguage, 1, Stream::start("xx", &[97]).push(0, 3)),
        (
            BadLanguageCode,
            1,
            empty().push(0, 4).push(0, 1).push(26, 3),
        ),
        (BadLanguageCode, 1, empty().push(0, 4).push(2, 1)),
        (
            LanguagesNotInOrder,
            1,
            empty().push(1, 4).language("fr").language("en"),
        ),
        (
            LanguagesNotInOrder,
            1,
            empty().push(1, 4).language("en").language("en"),
        ),
        (
            TooManyCharacters,
            1,
            empty().push(0, 4).language("en").push(65_536, 11),
        ),
        (BadCharacterList, 1, Stream::start("en", &[0x11_0000])),
        (BadCharacterList, 1, Stream::start("en", &[0xD800, 0xDC00])),
        (BadCharacterList, 1, Stream::start("en", &[97, 97])),
        (BadCharacterList, 1, Stream::start("en", &[98, 97])),
        (
            UnsupportedCharacter,
            1,
            Stream::start("en", &[0x20]).push(0, 3),
        ),
        (
            UnsupportedCharacter,
            1,
            Stream::start("en", &[0x378]).push(0, 3),
        ),
        (
            BadLanguageNumber,
            1,
            empty()
                .push(1, 4)
                .language("en")
                .language("fr")
                .push(0, 11)
                .push(97, 13)
                .push(2, 1)
                .push(0, 3),
        ),
        (WordTooLong, 1, a().push(24, 3)),
        (
            BadCharacterNumber,
            1,
            Stream::start("en", &[97, 98]).push(0, 3).push(2, 1),
        ),
        (RepeatedWord, 2, a().push(0, 3).push(0, 3)),
        (StrokesLeftOver, 1, a().push(0, 3).push(0, 1)),
    ];
    for (want, words, stream) in cases {
        for suite in Suite::ALL {
            let file = stream.seal(&test_key(), suite, words);
            let err = open_index(&file, &test_key()).unwrap_err();
            assert_eq!(err, SfiError::BadContents(want), "{suite:?}");
            assert!(err.to_string().starts_with("index file: "), "{err}");
        }
    }
}

#[test]
fn the_same_word_twice_depends_on_its_planes() {
    let two = |cp| {
        Stream::default()
            .push(1, 4)
            .language("en")
            .language("fr")
            .push(0, 11)
            .push(cp, 13)
            .push(0, 1)
            .push(0, 3)
            .push(1, 1)
            .push(0, 3)
            .seal(&test_key(), Suite::Sha384, 2)
    };
    // "a" in English and French is two words; a Hindi letter is one.
    assert_eq!(open_index(&two(97), &test_key()).unwrap().len(), 2);
    let err = open_index(&two(0x915), &test_key()).unwrap_err();
    assert_eq!(err, SfiError::BadContents(Corruption::RepeatedWord));
}

#[test]
fn signed_files_with_bad_packing() {
    let stream = Stream::start("en", &[97]).push(0, 3);
    let trits = stream.0.len() as u32;
    assert_ne!(trits % 5, 0, "the test needs padding");
    for suite in Suite::ALL {
        let good = stream.packed(&test_key(), suite);
        let open = |packed: &[u8]| {
            let file = sign(&test_key(), suite, 1, trits, packed);
            open_index(&file, &test_key())
        };
        assert!(open(&good).is_ok());
        let mut bad = good.clone();
        *bad.last_mut().unwrap() += 1;
        let want = SfiError::BadContents(Corruption::NonZeroPadding);
        assert_eq!(open(&bad).unwrap_err(), want);
        for byte in [243, 255] {
            let mut bad = good.clone();
            bad[0] = byte;
            let want = SfiError::BadContents(Corruption::ByteNotTritGroup);
            assert_eq!(open(&bad).unwrap_err(), want);
        }
    }
}

#[test]
fn the_longest_word_opens() {
    let stream = Stream::start("zgh", &[97]).push(23, 3);
    let file = stream.seal(&test_key(), Suite::Sha512, 1);
    let index = open_index(&file, &test_key()).unwrap();
    assert_eq!(index.entry(0).unwrap().word, "a".repeat(24));
}

#[test]
fn bad_queries() {
    let index = open_index(&sample(Suite::Sha384), &test_key()).unwrap();
    for limit in [0, 1001, usize::MAX] {
        assert!(index.search("a", "en", limit).is_err(), "{limit}");
    }
    assert_eq!(index.search("a", "en", 1000).unwrap().len(), 2);
    for word in ["", "a b", "\t", &"a".repeat(25)] {
        assert!(index.search(word, "en", 1).is_err(), "{word:?}");
    }
    for language in ["", "xx", "EN", "math"] {
        assert!(index.search("a", language, 1).is_err(), "{language:?}");
    }
    // A query may use characters the index does not hold.
    assert!(index.search("中🚀", "en", 1).is_ok());
}
