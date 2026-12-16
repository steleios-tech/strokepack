//! Search for mistyped words, against the vectors every library must match.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use sfi::{open_index, SfiError, WordIndex, MAX_RESULTS};

fn build(words: &[&str]) -> WordIndex {
    WordIndex::build(words.iter().map(|w| (*w, "en"))).unwrap()
}

fn found(index: &WordIndex, word: &str) -> Vec<String> {
    let matches = index.search_typed(word, "en", 10).unwrap();
    matches.into_iter().map(|m| m.word).collect()
}

#[test]
fn results_match_the_vectors() {
    let v = vectors("typed-vectors.json");
    let opened = open_index(&hex(&v["hex"]), &key(&v)).unwrap();
    let entries = v["entries"].as_array().unwrap();
    // The same words again, in the order this library stores them.
    let built = WordIndex::build(entries.iter().map(|e| (text(&e[0]), text(&e[1])))).unwrap();
    let queries = v["queries"].as_array().unwrap();
    assert!(queries.len() >= 60);
    for q in queries {
        let ranking = q["ranking"].as_array().unwrap();
        let want: Vec<_> = ranking
            .iter()
            .map(|r| {
                let e = &entries[r[0].as_u64().unwrap() as usize];
                let mistakes = r[1].as_u64().unwrap() as u32;
                (text(&e[0]).to_owned(), text(&e[1]).to_owned(), mistakes)
            })
            .collect();
        assert_eq!(want.len(), opened.len());
        for limit in [1, 2, 7, 50, want.len(), want.len() + 1] {
            for index in [&opened, &built] {
                let got: Vec<_> = index
                    .search_typed(text(&q["word"]), text(&q["language"]), limit)
                    .unwrap()
                    .into_iter()
                    .map(|m| (m.word, m.language.to_owned(), m.mistakes))
                    .collect();
                assert_eq!(got, want[..limit.min(want.len())], "{}", q["word"]);
            }
        }
    }
}

#[test]
fn a_mistyped_word_is_nearer_than_another_word() {
    let index = build(&["dog", "cats"]);
    assert_eq!(index.search("cat", "en", 1).unwrap()[0].word, "dog");
    assert_eq!(found(&index, "cat"), ["cats", "dog"]);
}

#[test]
fn mistakes_then_first_letter_then_wrong_letters() {
    let index = build(&["bat", "cut", "cats", "cat", "cot", "coats", "at"]);
    let want = ["cat", "cats", "cot", "cut", "at", "bat", "coats"];
    assert_eq!(found(&index, "cat"), want);
}

#[test]
fn edges() {
    let index = build(&["a", "abcdefghijklmnopqrstuvwx", "null"]);
    let far = index.search_typed("漢", "en", MAX_RESULTS).unwrap();
    let mistakes: Vec<_> = far.iter().map(|m| m.mistakes).collect();
    assert_eq!(mistakes, [1, 4, 24]);
    let long = index.search_typed("bcdefghijklmnopqrstuvwxa", "en", 1);
    assert_eq!(long.unwrap()[0].mistakes, 2);
    assert_eq!(found(&index, "nul")[0], "null");
}

#[test]
fn bad_queries_are_refused() {
    let index = build(&["cat"]);
    let long = "a".repeat(25);
    for word in ["", "a b", "a\t", "ca\0t", "\u{0378}", &long] {
        let refused = index.search_typed(word, "en", 10);
        assert!(
            matches!(refused, Err(SfiError::InvalidArgument(_))),
            "{word:?}"
        );
    }
    for limit in [0, MAX_RESULTS + 1, usize::MAX] {
        assert!(index.search_typed("cat", "en", limit).is_err());
    }
    for language in ["", "xx", "EN"] {
        assert!(index.search_typed("cat", language, 10).is_err());
    }
}
