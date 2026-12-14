//! Conformance against docs/sfi/vectors.json, for every cipher suite.

// A test crate: failing loudly is how a test reports. clippy.toml allows this
// inside #[test] functions; this covers the helpers next to them too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use sfi::{open_index, CipherSuite, Corruption, HeaderError, MasterKey, SfiError, SurfaceCipher};

const DAMAGED: &str = "wrong key or damaged index file";

fn suites(v: &serde_json::Value) -> Vec<(CipherSuite, &serde_json::Value)> {
    v["suites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                CipherSuite::from_name(s["name"].as_str().unwrap()).unwrap(),
                s,
            )
        })
        .collect()
}

#[test]
fn every_suite_published_with_matching_ids() {
    let v = vectors();
    let got: Vec<(String, u64)> = v["suites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap().to_owned(),
                s["id"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("aes-256-ctr".into(), 1),
            ("chacha20".into(), 2),
            ("aes-256-ctr-sha384".into(), 3),
            ("aes-256-ctr-sha512".into(), 4),
        ]
    );
    for (suite, s) in suites(&v) {
        assert_eq!(u64::from(suite.id()), s["id"].as_u64().unwrap());
        assert_eq!(CipherSuite::from_id(suite.id()), Some(suite));
        assert_eq!(suite.hash().name(), s["hash"].as_str().unwrap());
        assert_eq!(suite.tag_bytes() as u64, s["tagBytes"].as_u64().unwrap());
    }
    assert_eq!(CipherSuite::ALL.len(), got.len());
}

#[test]
fn sub_keys() {
    let v = vectors();
    for (suite, s) in suites(&v) {
        let c = SurfaceCipher::new(&key(&v), suite).unwrap();
        assert_eq!(
            to_hex(c.enc_key()),
            s["encKey"].as_str().unwrap(),
            "{suite:?}"
        );
        assert_eq!(
            to_hex(c.mac_key()),
            s["macKey"].as_str().unwrap(),
            "{suite:?}"
        );
        assert_eq!(c.mac_key().len(), suite.tag_bytes(), "{suite:?}");
    }
    assert_eq!(
        to_hex(
            SurfaceCipher::new(&key(&v), CipherSuite::ChaCha20)
                .unwrap()
                .mac_key()
        ),
        v["macKey"].as_str().unwrap()
    );
}

#[test]
fn raw_keystream_bytes() {
    let v = vectors();
    for (suite, s) in suites(&v) {
        let enc: [u8; 32] = hex(s["encKey"].as_str().unwrap()).try_into().unwrap();
        let mut ks = suite.keystream(&enc, &nonce(&v));
        let mut buf = [0xAAu8; 32];
        ks.fill(&mut buf).unwrap();
        assert_eq!(
            to_hex(&buf),
            s["keystreamBytes"].as_str().unwrap(),
            "{suite:?}"
        );
    }
}

#[test]
fn keystream_trits() {
    let v = vectors();
    for (suite, s) in suites(&v) {
        let ks = SurfaceCipher::new(&key(&v), suite)
            .unwrap()
            .keystream(&nonce(&v), 40)
            .unwrap();
        let got: String = ks.iter().map(|t| char::from(b'0' + t)).collect();
        assert_eq!(got, s["keystream"].as_str().unwrap(), "{suite:?}");
    }
}

#[test]
fn files_open_to_words_alphabet_language() {
    let v = vectors();
    let words: Vec<String> = v["words"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap().to_owned())
        .collect();
    let alphabet: Vec<u32> = v["alphabet"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_u64().unwrap() as u32)
        .collect();
    for (suite, s) in suites(&v) {
        let opened = open_index(&hex(s["file"].as_str().unwrap()), &key(&v)).unwrap();
        assert_eq!(opened.language, v["language"].as_str().unwrap());
        assert_eq!(opened.suite, suite);
        assert_eq!(opened.index.alphabet(), alphabet.as_slice());
        assert_eq!(opened.index.words(), words, "{suite:?}");
        assert_eq!(opened.index.len(), words.len());
    }
}

#[test]
fn resealing_the_vector_plaintext_reproduces_each_file() {
    // Checks the encrypt direction too: same key, nonce and stream give
    // the published file byte for byte.
    let v = vectors();
    let opened = open_index(&suite_file(&v, "chacha20"), &key(&v)).unwrap();
    let alphabet = opened.index.alphabet().to_vec();
    let words: Vec<Vec<u32>> = opened
        .index
        .words()
        .iter()
        .map(|w| {
            w.chars()
                .map(|c| alphabet.iter().position(|&a| a == c as u32).unwrap() as u32)
                .collect()
        })
        .collect();
    let plain = Stream::index(&alphabet, &words).0;
    for (suite, s) in suites(&v) {
        let file = seal(
            &key(&v),
            suite,
            "en",
            words.len() as u32,
            &nonce(&v),
            &plain,
        );
        assert_eq!(to_hex(&file), s["file"].as_str().unwrap(), "{suite:?}");
    }
}

#[test]
fn search_rankings_match_vectors() {
    let v = vectors();
    let n = v["words"].as_array().unwrap().len();
    for (suite, s) in suites(&v) {
        let opened = open_index(&hex(s["file"].as_str().unwrap()), &key(&v)).unwrap();
        for q in v["queries"].as_array().unwrap() {
            let query = q["query"].as_str().unwrap();
            let got: Vec<(String, u64, u64)> = opened
                .index
                .nearest(query, n)
                .unwrap()
                .into_iter()
                .map(|m| (m.word, u64::from(m.m), u64::from(m.a)))
                .collect();
            let want: Vec<(String, u64, u64)> = q["top"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    (
                        t["word"].as_str().unwrap().to_owned(),
                        t["m"].as_u64().unwrap(),
                        t["a"].as_u64().unwrap(),
                    )
                })
                .collect();
            assert_eq!(got, want, "{suite:?} {query}");
            // A smaller limit is a prefix of the full ranking.
            let top2 = opened.index.nearest(query, 2).unwrap();
            assert_eq!(top2.len(), 2.min(want.len()));
            assert_eq!(
                top2.first().map(|m| m.word.clone()),
                want.first().map(|w| w.0.clone())
            );
        }
    }
}

#[test]
fn every_single_byte_change_is_refused() {
    let v = vectors();
    for (suite, s) in suites(&v) {
        let file = hex(s["file"].as_str().unwrap());
        for i in 0..file.len() {
            for mask in [0x01u8, 0x80, 0xFF] {
                let mut bad = file.clone();
                bad[i] ^= mask;
                assert!(
                    open_index(&bad, &key(&v)).is_err(),
                    "{suite:?} byte {i} mask {mask:#x}"
                );
            }
        }
    }
}

#[test]
fn unknown_suites_and_version_1_refused() {
    let v = vectors();
    for name in ["chacha20", "aes-256-ctr"] {
        let file = suite_file(&v, name);
        for sid in [0u8, 5, 255] {
            let mut bad = file.clone();
            bad[4] = sid;
            let err = open_index(&bad, &key(&v)).unwrap_err();
            assert_eq!(
                err,
                SfiError::NotSealedIndex(HeaderError::UnknownSuite(sid))
            );
            assert_eq!(
                err.to_string(),
                format!("not a sealed index: unknown cipher suite {sid}")
            );
        }
        let mut bad = file.clone();
        bad[3] = 1;
        let err = open_index(&bad, &key(&v)).unwrap_err();
        assert_eq!(err.to_string(), "not a sealed index: unknown version 1");
    }
    // Relabelling a file to another known suite fails the tag (same tag
    // length) or the length check (another tag length).
    for (suite, s) in suites(&v) {
        for other in CipherSuite::ALL {
            if other == suite {
                continue;
            }
            let mut relabelled = hex(s["file"].as_str().unwrap());
            relabelled[4] = other.id();
            let want = if other.tag_bytes() == suite.tag_bytes() {
                SfiError::Damaged(Corruption::Tag)
            } else {
                SfiError::NotSealedIndex(HeaderError::LengthMismatch)
            };
            assert_eq!(
                open_index(&relabelled, &key(&v)).unwrap_err(),
                want,
                "{suite:?} as {other:?}"
            );
        }
    }
    assert_eq!(
        CipherSuite::from_name("rc4").unwrap_err(),
        SfiError::UnknownSuiteName
    );
    assert_eq!(
        CipherSuite::from_name("ChaCha20").unwrap_err(),
        SfiError::UnknownSuiteName
    );
}

#[test]
fn tag_length_is_the_suites() {
    let v = vectors();
    for (suite, s) in suites(&v) {
        let file = hex(s["file"].as_str().unwrap());
        let mut longer = file.clone();
        longer.push(0);
        let cut = file.len() - suite.tag_bytes();
        for bad in [&file[..file.len() - 1], &file[..cut], longer.as_slice()] {
            assert!(
                matches!(
                    open_index(bad, &key(&v)).unwrap_err(),
                    SfiError::NotSealedIndex(_)
                ),
                "{suite:?} with {} bytes",
                bad.len()
            );
        }
        let c = SurfaceCipher::new(&key(&v), suite).unwrap();
        let (body, tag) = file.split_at(cut);
        assert!(c.verify(body, tag).is_ok());
        assert_eq!(
            c.verify(body, &tag[..tag.len() - 1]).unwrap_err(),
            SfiError::Damaged(Corruption::Tag)
        );
    }
}

#[test]
fn wrong_key_refused_with_one_message() {
    let v = vectors();
    let mut other = [7u8; 32];
    other[31] = 6;
    for (_, s) in suites(&v) {
        let file = hex(s["file"].as_str().unwrap());
        for k in [MasterKey::from_bytes([0; 32]), MasterKey::from_bytes(other)] {
            let err = open_index(&file, &k).unwrap_err();
            assert_eq!(err, SfiError::Damaged(Corruption::Tag));
            assert_eq!(err.to_string(), DAMAGED);
        }
    }
}

/// Georgian, Burmese, Persian and Tibetan indexes, for every suite.
#[test]
fn other_script_planes_match_vectors() {
    let v = vectors();
    let planes = v["planes"].as_array().unwrap();
    let langs: Vec<&str> = planes
        .iter()
        .map(|p| p["language"].as_str().unwrap())
        .collect();
    assert_eq!(langs, ["ka", "my", "fa", "bo"]);
    for p in planes {
        let lang = p["language"].as_str().unwrap();
        let words: Vec<&str> = p["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        let alphabet: Vec<u32> = p["alphabet"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| u32::try_from(c.as_u64().unwrap()).unwrap())
            .collect();
        for f in p["files"].as_array().unwrap() {
            let suite = f["suite"].as_str().unwrap();
            let opened = open_index(&hex(f["file"].as_str().unwrap()), &key(&v))
                .unwrap_or_else(|e| panic!("{lang} {suite}: {e}"));
            assert_eq!(opened.language, lang, "{suite}");
            assert_eq!(opened.suite.name(), suite, "{lang}");
            assert_eq!(opened.index.alphabet(), alphabet, "{lang} {suite}");
            assert_eq!(opened.index.words(), words, "{lang} {suite}");
            for q in p["queries"].as_array().unwrap() {
                let query = q["query"].as_str().unwrap();
                let got: Vec<(String, u64, u64)> = opened
                    .index
                    .nearest(query, words.len())
                    .unwrap()
                    .into_iter()
                    .map(|m| (m.word, u64::from(m.m), u64::from(m.a)))
                    .collect();
                let want: Vec<(String, u64, u64)> = q["top"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| {
                        (
                            t["word"].as_str().unwrap().to_owned(),
                            t["m"].as_u64().unwrap(),
                            t["a"].as_u64().unwrap(),
                        )
                    })
                    .collect();
                assert_eq!(got, want, "{lang} {suite} {query}");
            }
        }
    }
}
