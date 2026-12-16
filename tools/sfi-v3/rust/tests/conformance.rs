//! The vectors in tests/, which the TypeScript reader must match as well.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use sfi::{info, open_index, word_planes, Suite, WordIndex};

fn entries(index: &WordIndex) -> Vec<(String, String)> {
    (0..index.len())
        .map(|i| index.entry(i).unwrap())
        .map(|e| (e.word, e.language.to_owned()))
        .collect()
}

#[test]
fn files_open_to_the_words_they_were_made_from() {
    let v = vectors("index-vectors.json");
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 4);
    for f in files {
        let file = hex(&f["hex"]);
        let want: Vec<_> = f["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (text(&e[0]).to_owned(), text(&e[1]).to_owned()))
            .collect();
        let index = open_index(&file, &key(&v)).unwrap();
        assert_eq!(entries(&index), want);
        assert!(!index.is_empty());
        assert_eq!(index.entry(index.len()), None);
        let i = info(&file).unwrap();
        assert_eq!(u64::from(i.suite.id()), f["suite"].as_u64().unwrap());
        assert_eq!(i.words as usize, want.len());
    }
}

#[test]
fn planes_match() {
    let v = vectors("search-vectors.json");
    for e in v["entries"].as_array().unwrap() {
        let planes = word_planes(text(&e[0]), text(&e[1])).unwrap();
        assert_eq!(planes.join(" "), text(&e[2]), "{e}");
    }
}

#[test]
fn rankings_match_at_every_limit() {
    let v = vectors("search-vectors.json");
    let index = open_index(&hex(&v["hex"]), &key(&v)).unwrap();
    let queries = v["queries"].as_array().unwrap();
    assert!(queries.len() >= 20);
    for q in queries {
        let want: Vec<_> = q["ranking"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let e = index.entry(r[0].as_u64().unwrap() as usize).unwrap();
                let count = |i: usize| r[i].as_u64().unwrap() as u32;
                (e.word, e.language, count(1), count(2))
            })
            .collect();
        assert_eq!(want.len(), index.len());
        for limit in 1..=want.len() + 1 {
            let got: Vec<_> = index
                .search(text(&q["word"]), text(&q["language"]), limit)
                .unwrap()
                .into_iter()
                .map(|m| (m.word, m.language, m.equal, m.near))
                .collect();
            assert_eq!(got, want[..limit.min(want.len())], "{}", q["word"]);
        }
    }
}

#[test]
fn both_suites_hold_the_same_index() {
    let v = vectors("index-vectors.json");
    let k = key(&v);
    let plain = Stream::start("en", &[97]).push(0, 3);
    for suite in Suite::ALL {
        let index = open_index(&plain.seal(&k, suite, 1), &k).unwrap();
        assert_eq!(entries(&index), [("a".to_owned(), "en".to_owned())]);
        assert_eq!(index.search("a", "fr", 1).unwrap()[0].cosine, 1.0);
    }
}
