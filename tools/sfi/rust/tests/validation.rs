//! Key files, header bounds, and post-tag validation of the stroke stream.

// A test crate: failing loudly is how a test reports. clippy.toml allows this
// inside #[test] functions; this covers the helpers next to them too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use sfi::{
    open_index, pack_trits, parse_key_file, CipherSuite, Corruption, HeaderError, MasterKey,
    SfiError, MAX_TRITS,
};

const HEX64: &str = "0707070707070707070707070707070707070707070707070707070707070707";

fn header_err(file: &[u8], key: &MasterKey) -> HeaderError {
    match open_index(file, key) {
        Err(SfiError::NotSealedIndex(h)) => h,
        other => panic!("expected a header error, got {other:?}"),
    }
}

fn damaged(file: &[u8], key: &MasterKey) -> Corruption {
    match open_index(file, key) {
        Err(e @ SfiError::Damaged(c)) => {
            assert_eq!(e.to_string(), "wrong key or damaged index file");
            c
        }
        other => panic!("expected a damaged-file error, got {other:?}"),
    }
}

// ---- key files ------------------------------------------------------------

#[test]
fn key_file_accepts() {
    let want = [7u8; 32];
    for text in [
        HEX64.to_owned(),
        format!("{HEX64}\n"),
        format!("{HEX64}\r\n"),
        HEX64.to_uppercase(),
    ] {
        assert_eq!(
            parse_key_file(text.as_bytes()).unwrap().as_bytes(),
            &want,
            "{text:?}"
        );
    }
    let mixed = "aBcDeF0123456789".repeat(4);
    let k = parse_key_file(mixed.as_bytes()).unwrap();
    assert_eq!(
        k.as_bytes()[..8],
        [0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89]
    );
}

#[test]
fn key_file_rejects() {
    let cases: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        "07".repeat(31).into_bytes(),
        "07".repeat(33).into_bytes(),
        format!("{HEX64}0").into_bytes(),
        "zz".repeat(32).into_bytes(),
        format!("{HEX64}\n\n").into_bytes(),
        format!("{HEX64}\r").into_bytes(),
        format!("{HEX64}\n\r").into_bytes(),
        format!("{HEX64} ").into_bytes(),
        format!(" {HEX64}").into_bytes(),
        format!("0x{}", &HEX64[2..]).into_bytes(),
        format!("{}é", &HEX64[..63]).into_bytes(),
        vec![b'0'; 129],
        vec![b'0'; 128],
    ];
    for bad in cases {
        let err = parse_key_file(&bad).unwrap_err();
        assert_eq!(err, SfiError::KeyFile, "{bad:?}");
        assert_eq!(err.to_string(), "key file must hold 64 hex characters");
    }
}

#[test]
fn keys_are_never_printed() {
    let k = parse_key_file(HEX64.as_bytes()).unwrap();
    assert_eq!(format!("{k:?}"), "MasterKey(<redacted>)");
    let c = sfi::SurfaceCipher::new(&k, CipherSuite::ChaCha20).unwrap();
    let dbg = format!("{c:?}");
    assert!(!dbg.contains("07") && !dbg.contains("5f66"), "{dbg}");
}

// ---- header bounds ------------------------------------------------------------

#[test]
fn truncated_and_extended_files_refused() {
    let v = vectors();
    let k = key(&v);
    for name in ["aes-256-ctr", "chacha20"] {
        let file = suite_file(&v, name);
        assert_eq!(header_err(&[], &k), HeaderError::WrongMagic);
        assert_eq!(header_err(&file[..5], &k), HeaderError::WrongMagic);
        assert_eq!(header_err(&file[..40], &k), HeaderError::TooShort);
        assert_eq!(
            header_err(&file[..file.len() - 1], &k),
            HeaderError::LengthMismatch
        );
        assert_eq!(
            header_err(&file[..file.len() - 32], &k),
            HeaderError::LengthMismatch
        );
        let mut longer = file.clone();
        longer.push(0);
        assert_eq!(header_err(&longer, &k), HeaderError::LengthMismatch);
        // Truncating every prefix never panics and never opens.
        for n in 0..file.len() {
            assert!(open_index(&file[..n], &k).is_err(), "{name} prefix {n}");
        }
    }
}

#[test]
fn bad_magic_and_language_refused() {
    let v = vectors();
    let k = key(&v);
    let file = suite_file(&v, "chacha20");
    let mut bad = file.clone();
    bad[0] = b's';
    assert_eq!(header_err(&bad, &k), HeaderError::WrongMagic);
    for lang in [*b"En", *b"e1", *b"e-", [0xC3, 0xA9]] {
        let mut bad = file.clone();
        bad[6..8].copy_from_slice(&lang);
        assert_eq!(header_err(&bad, &k), HeaderError::BadLanguage, "{lang:?}");
    }
    let nonce = nonce(&v);
    let plain = Stream::index(&[97], &[vec![0]]).0;
    for lang in ["e", "engl"] {
        let f = seal(&k, CipherSuite::ChaCha20, lang, 1, &nonce, &plain);
        assert_eq!(header_err(&f, &k), HeaderError::BadLanguage, "{lang}");
    }
    for lang in ["en", "deu"] {
        let f = seal(&k, CipherSuite::ChaCha20, lang, 1, &nonce, &plain);
        assert_eq!(open_index(&f, &k).unwrap().language, lang);
    }
}

#[test]
fn word_count_and_stream_length_bounds() {
    let v = vectors();
    let k = key(&v);
    let file = suite_file(&v, "aes-256-ctr");
    let words_at = 8;
    for count in [0u32, 5_000_001, u32::MAX] {
        let mut bad = file.clone();
        bad[words_at..words_at + 4].copy_from_slice(&count.to_be_bytes());
        assert_eq!(header_err(&bad, &k), HeaderError::BadWordCount, "{count}");
    }
    for trits in [MAX_TRITS as u32 + 1, u32::MAX] {
        let mut bad = file.clone();
        bad[words_at + 4..words_at + 8].copy_from_slice(&trits.to_be_bytes());
        assert_eq!(header_err(&bad, &k), HeaderError::StreamTooLong, "{trits}");
    }
    // A word count that the stream cannot satisfy is caught after the tag.
    let nonce = nonce(&v);
    let plain = Stream::index(&[97], &[vec![0]]).0;
    let f = seal(&k, CipherSuite::ChaCha20, "en", 5_000_000, &nonce, &plain);
    assert_eq!(damaged(&f, &k), Corruption::StreamEndsEarly);
}

// ---- authenticated but invalid streams (needs the right key) -----------------

fn both(plain: &[u8], words: u32) -> Vec<(CipherSuite, Vec<u8>)> {
    let v = vectors();
    CipherSuite::ALL
        .into_iter()
        .map(|s| (s, seal(&key(&v), s, "en", words, &nonce(&v), plain)))
        .collect()
}

fn expect(plain: &[u8], words: u32, want: Corruption) {
    let k = key(&vectors());
    for (suite, f) in both(plain, words) {
        assert_eq!(damaged(&f, &k), want, "{suite:?}");
    }
}

#[test]
fn well_formed_minimal_and_maximal_words_open() {
    let k = key(&vectors());
    let plain = Stream::index(&[97, 98], &[vec![0], vec![1; 24]]).0;
    for (_, f) in both(&plain, 2) {
        let idx = open_index(&f, &k).unwrap().index;
        assert_eq!(idx.words(), ["a".to_owned(), "b".repeat(24)]);
    }
}

#[test]
fn trailing_and_missing_trits_refused() {
    let mut s = Stream::index(&[97, 98], &[vec![0, 1]]);
    s.push(0, 1);
    expect(&s.0, 1, Corruption::TrailingStrokes);
    let s = Stream::index(&[97, 98], &[vec![0, 1]]);
    expect(&s.0[..s.0.len() - 1], 1, Corruption::StreamEndsEarly);
    expect(&s.0, 2, Corruption::StreamEndsEarly);
    expect(&[], 1, Corruption::StreamEndsEarly);
}

#[test]
fn repeated_word_refused() {
    let s = Stream::index(&[97, 98], &[vec![0, 1], vec![1], vec![0, 1]]);
    expect(&s.0, 3, Corruption::RepeatedWord);
}

#[test]
fn alphabet_must_be_sorted_unique_and_on_the_plane() {
    expect(
        &Stream::index(&[98, 97], &[vec![0]]).0,
        1,
        Corruption::AlphabetNotSorted,
    );
    expect(
        &Stream::index(&[97, 97], &[vec![0]]).0,
        1,
        Corruption::AlphabetNotSorted,
    );
    for off in [32u32, 0x2D, 0xD800, 0x11_0000, 1_594_322, 0x0378] {
        expect(
            &Stream::index(&[off], &[vec![0]]).0,
            1,
            Corruption::AlphabetOffPlane,
        );
    }
}

#[test]
fn positions_and_lengths_bounded() {
    expect(
        &Stream::index(&[97, 98], &[vec![2]]).0,
        1,
        Corruption::PositionBeyondAlphabet,
    );
    expect(
        &Stream::index(&[97], &[vec![242]]).0,
        1,
        Corruption::PositionBeyondAlphabet,
    );
    // length − 1 = 24..26 in 3 trits means 25..27 characters.
    for n in [25usize, 27] {
        let s = Stream::index(&[97], &[vec![0; n]]);
        expect(&s.0, 1, Corruption::WordTooLong);
    }
}

#[test]
fn packing_errors_behind_a_valid_tag_refused() {
    let v = vectors();
    let k = key(&v);
    let nonce = nonce(&v);
    let plain = Stream::index(&[97], &[vec![0]]).0; // 5 + 13 + 3 + 5 = 26 trits
    assert_eq!(plain.len(), 26);
    for suite in CipherSuite::ALL {
        let c = encrypt(&k, suite, &nonce, &plain);
        let mut packed = pack_trits(&c).unwrap();
        let last = packed.len() - 1;
        // Non-zero padding trit in the final group.
        let mut pad = packed.clone();
        pad[last] += 1;
        let f = seal_packed(&k, suite, "en", 1, 26, &nonce, &pad);
        assert_eq!(damaged(&f, &k), Corruption::NonZeroPadding, "{suite:?}");
        // A byte that is not a trit group.
        packed[0] = 243;
        let f = seal_packed(&k, suite, "en", 1, 26, &nonce, &packed);
        assert_eq!(damaged(&f, &k), Corruption::ByteNotTritGroup, "{suite:?}");
        packed[0] = 255;
        let f = seal_packed(&k, suite, "en", 1, 26, &nonce, &packed);
        assert_eq!(damaged(&f, &k), Corruption::ByteNotTritGroup, "{suite:?}");
    }
}
