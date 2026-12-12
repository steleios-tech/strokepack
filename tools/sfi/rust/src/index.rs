//! The flat word index and its exact integer ranking (spec §3, §6).

use crate::error::{Corruption, Result, SfiError};
use crate::plane::on_language_plane;
use crate::trits::{stroke_digits, STROKES};
use std::cmp::Ordering;
use std::collections::HashSet;

/// Longest word (and query), in characters.
pub const MAX_WORD_LENGTH: usize = 24;
/// Largest alphabet (positions fit in 5 trits).
pub const MAX_ALPHABET: usize = 243;
/// Largest `limit` accepted by [`FlatIndex::nearest`].
pub const MAX_LIMIT: usize = 1000;

/// One search hit: the word and its counts of equal (`m`) and 45° (`a`) strokes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub word: String,
    pub m: u32,
    pub a: u32,
}

/// A validated word list over a sorted alphabet on the language plane.
#[derive(Debug, Clone)]
pub struct FlatIndex {
    alphabet: Vec<u32>,
    words: Vec<Vec<u8>>,
    digits: Vec<[u8; STROKES]>,
}

/// Decides `0 ≤ x + y·√2` exactly.
pub(crate) fn nonneg_sqrt2(x: i128, y: i128) -> bool {
    if x >= 0 {
        y >= 0 || 2 * y * y <= x * x
    } else {
        y > 0 && x * x <= 2 * y * y
    }
}

/// True when (m1, a1, l1) ranks at least as high as (m2, a2, l2).
pub(crate) fn at_least(m1: i128, a1: i128, l1: i128, m2: i128, a2: i128, l2: i128) -> bool {
    nonneg_sqrt2(
        (4 * m1 * m1 + 2 * a1 * a1) * l2 - (4 * m2 * m2 + 2 * a2 * a2) * l1,
        4 * m1 * a1 * l2 - 4 * m2 * a2 * l1,
    )
}

/// (M, A) for one pair of characters.
fn pair_kernel(q: &[u8; STROKES], w: &[u8; STROKES]) -> (u32, u32) {
    let mut m = 0;
    let mut a = 0;
    for (&x, &y) in q.iter().zip(w) {
        if x == y {
            m += 1;
        } else if x == 1 || y == 1 {
            a += 1;
        }
    }
    (m, a)
}

struct Scored {
    m: u32,
    a: u32,
    len: usize,
    i: usize,
}

impl FlatIndex {
    /// Builds an index, validating every invariant of spec §3.
    pub fn new(alphabet: Vec<u32>, words: Vec<Vec<u8>>) -> Result<Self> {
        let bad = |c| Err(SfiError::Damaged(c));
        if alphabet.is_empty() || alphabet.len() > MAX_ALPHABET {
            return bad(Corruption::AlphabetNotSorted);
        }
        if alphabet.windows(2).any(|p| matches!(p, [a, b] if b <= a)) {
            return bad(Corruption::AlphabetNotSorted);
        }
        if !alphabet.iter().all(|&cp| on_language_plane(cp)) {
            return bad(Corruption::AlphabetOffPlane);
        }
        let mut seen = HashSet::with_capacity(words.len());
        for w in &words {
            if w.is_empty() || w.len() > MAX_WORD_LENGTH {
                return bad(Corruption::WordTooLong);
            }
            if w.iter().any(|&p| usize::from(p) >= alphabet.len()) {
                return bad(Corruption::PositionBeyondAlphabet);
            }
            if !seen.insert(w.as_slice()) {
                return bad(Corruption::RepeatedWord);
            }
        }
        let digits = alphabet.iter().map(|&cp| stroke_digits(cp)).collect();
        Ok(Self {
            alphabet,
            words,
            digits,
        })
    }

    /// The alphabet's code points, ascending.
    pub fn alphabet(&self) -> &[u32] {
        &self.alphabet
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Word `i` as a string, or `None` past the end.
    pub fn word(&self, i: usize) -> Option<String> {
        let w = self.words.get(i)?;
        w.iter()
            .map(|&p| {
                self.alphabet
                    .get(usize::from(p))
                    .copied()
                    .and_then(char::from_u32)
            })
            .collect()
    }

    /// All words, in file order.
    pub fn words(&self) -> Vec<String> {
        (0..self.words.len()).filter_map(|i| self.word(i)).collect()
    }

    /// The `limit` (1–1000) words nearest to `query` (1–24 characters on the
    /// language plane), ranked exactly as spec §6.
    pub fn nearest(&self, query: &str, limit: usize) -> Result<Vec<Match>> {
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(SfiError::InvalidArgument("limit must be 1-1000"));
        }
        let q: Vec<u32> = query.chars().map(u32::from).collect();
        if q.is_empty() || q.len() > MAX_WORD_LENGTH || !q.iter().all(|&cp| on_language_plane(cp)) {
            return Err(SfiError::InvalidArgument(
                "query must be 1-24 letters, marks or digits",
            ));
        }
        let rows: Vec<Vec<(u32, u32)>> = q
            .iter()
            .map(|&cp| {
                let qd = stroke_digits(cp);
                self.digits.iter().map(|ad| pair_kernel(&qd, ad)).collect()
            })
            .collect();
        let mut scored: Vec<Scored> = self
            .words
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let (mut m, mut a) = (0, 0);
                for (row, &p) in rows.iter().zip(w) {
                    if let Some(&(dm, da)) = row.get(usize::from(p)) {
                        m += dm;
                        a += da;
                    }
                }
                Scored {
                    m,
                    a,
                    len: w.len(),
                    i,
                }
            })
            .collect();
        scored.sort_by(|x, y| self.compare(x, y));
        Ok(scored
            .into_iter()
            .take(limit)
            .filter_map(|s| {
                Some(Match {
                    word: self.word(s.i)?,
                    m: s.m,
                    a: s.a,
                })
            })
            .collect())
    }

    fn compare(&self, x: &Scored, y: &Scored) -> Ordering {
        let (m1, a1, l1) = (i128::from(x.m), i128::from(x.a), x.len as i128);
        let (m2, a2, l2) = (i128::from(y.m), i128::from(y.a), y.len as i128);
        let xy = at_least(m1, a1, l1, m2, a2, l2);
        let yx = at_least(m2, a2, l2, m1, a1, l1);
        match (xy, yx) {
            // Exact tie: code point order (the alphabet is sorted, so
            // comparing positions compares code points; a prefix comes first).
            (true, true) => self.words.get(x.i).cmp(&self.words.get(y.i)),
            (true, false) => Ordering::Less,
            _ => Ordering::Greater,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqrt2_sign() {
        assert!(nonneg_sqrt2(0, 0));
        assert!(nonneg_sqrt2(3, -2)); // 3 - 2.83 > 0
        assert!(!nonneg_sqrt2(1, -1));
        assert!(nonneg_sqrt2(-1, 1));
        assert!(!nonneg_sqrt2(-2, 1)); // -2 + 1.41 < 0
        assert!(!nonneg_sqrt2(-1, 0));
    }

    #[test]
    fn extreme_scores_do_not_overflow() {
        let max = (13 * MAX_WORD_LENGTH) as i128;
        assert!(at_least(max, 0, 24, 0, 0, 1));
        assert!(!at_least(0, 0, 1, max, 0, 24));
        // 312·√2 / √1 beats 2·312 / √24.
        assert!(at_least(0, max, 1, max, 0, 24));
        assert!(!at_least(max, 0, 24, 0, max, 1));
        assert!(at_least(max, max, 24, max, max, 24)); // reflexive
    }

    #[test]
    fn constructor_rejects() {
        let ok = || vec![vec![0u8], vec![1]];
        assert!(FlatIndex::new(vec![97, 98], ok()).is_ok());
        let err = |a: Vec<u32>, w: Vec<Vec<u8>>| match FlatIndex::new(a, w) {
            Err(SfiError::Damaged(c)) => c,
            other => panic!("{other:?}"),
        };
        assert_eq!(err(vec![98, 97], ok()), Corruption::AlphabetNotSorted);
        assert_eq!(err(vec![97, 97], ok()), Corruption::AlphabetNotSorted);
        assert_eq!(err(vec![], vec![]), Corruption::AlphabetNotSorted);
        assert_eq!(err(vec![32, 97], ok()), Corruption::AlphabetOffPlane);
        assert_eq!(err(vec![97, 0xD800], ok()), Corruption::AlphabetOffPlane);
        assert_eq!(
            err(vec![97, 98], vec![vec![2]]),
            Corruption::PositionBeyondAlphabet
        );
        assert_eq!(
            err(vec![97, 98], vec![vec![0], vec![0]]),
            Corruption::RepeatedWord
        );
        assert_eq!(err(vec![97], vec![vec![0; 25]]), Corruption::WordTooLong);
        assert_eq!(err(vec![97], vec![vec![]]), Corruption::WordTooLong);
        assert!(FlatIndex::new(vec![97], vec![vec![0; 24]]).is_ok());
    }

    #[test]
    fn query_and_limit_validation() {
        let idx = FlatIndex::new(vec![97, 98], vec![vec![0], vec![1, 0]]).unwrap();
        assert!(idx.nearest("a", 0).is_err());
        assert!(idx.nearest("a", 1001).is_err());
        assert_eq!(idx.nearest("a", 1000).unwrap().len(), 2);
        assert!(idx.nearest("", 5).is_err());
        assert!(idx.nearest("a b", 5).is_err());
        assert!(idx.nearest("a-", 5).is_err());
        assert!(idx.nearest(&"a".repeat(25), 5).is_err());
        assert!(idx.nearest(&"a".repeat(24), 5).is_ok());
        // Query characters need not be in the alphabet, only on the plane.
        assert!(idx.nearest("中", 5).is_ok());
        let top = idx.nearest("a", 1).unwrap();
        assert_eq!(
            top,
            vec![Match {
                word: "a".into(),
                m: 13,
                a: 0
            }]
        );
    }

    #[test]
    fn ties_order_by_code_points_prefix_first() {
        // Words that differ only after the query's length score the same.
        let idx = FlatIndex::new(vec![97, 98, 99], vec![vec![0, 2], vec![0, 1]]).unwrap();
        let r = idx.nearest("a", 10).unwrap();
        assert_eq!(
            r.iter().map(|m| m.word.as_str()).collect::<Vec<_>>(),
            ["ab", "ac"]
        );
    }
}
