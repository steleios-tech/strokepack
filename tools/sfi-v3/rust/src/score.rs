//! Similarity with whole numbers only (proved in formal/Formal/Alignment.lean).

use crate::trits::STROKES;
use std::cmp::Ordering;

/// Counts over the lined-up characters of a query and a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Score {
    /// Equal strokes.
    pub equal: u32,
    /// Strokes 45 degrees apart.
    pub near: u32,
    /// The word's length in characters.
    pub len: u32,
}

/// The strokes two code points have in common, as (equal, near).
pub(crate) fn pair(p: u32, q: u32) -> (u32, u32) {
    let (mut x, mut y, mut equal, mut near) = (p, q, 0, 0);
    for _ in 0..STROKES {
        let (a, b) = (x % 3, y % 3); // 0 is '\', 1 is '|', 2 is '/'
        if a == b {
            equal += 1;
        } else if a == 1 || b == 1 {
            near += 1;
        }
        x /= 3;
        y /= 3;
    }
    (equal, near)
}

/// Decides `0 <= x + y * sqrt(2)` exactly. Values here stay below 2^25.
fn nonneg_sqrt2(x: i64, y: i64) -> bool {
    if x >= 0 {
        y >= 0 || 2 * y * y <= x * x
    } else {
        y > 0 && x * x <= 2 * y * y
    }
}

impl Score {
    /// `Less` when `self` is the better match, as in a best-first sort.
    pub fn best_first(&self, other: &Self) -> Ordering {
        let (m, a, l) = self.wide();
        let (n, b, k) = other.wide();
        // (2M + A√2)² = (4M² + 2A²) + 4MA√2, cross-multiplied by the lengths.
        let x = (4 * m * m + 2 * a * a) * k - (4 * n * n + 2 * b * b) * l;
        let y = 4 * m * a * k - 4 * n * b * l;
        match (nonneg_sqrt2(x, y), nonneg_sqrt2(-x, -y)) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            _ => Ordering::Greater,
        }
    }

    /// For display only, never for ranking.
    pub fn cosine(&self, query_len: usize) -> f64 {
        let sum = f64::from(self.equal) + f64::from(self.near) * std::f64::consts::FRAC_1_SQRT_2;
        sum / (STROKES as f64 * (f64::from(self.len) * query_len as f64).sqrt())
    }

    fn wide(&self) -> (i64, i64, i64) {
        (self.equal.into(), self.near.into(), self.len.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(equal: u32, near: u32, len: u32) -> Score {
        Score { equal, near, len }
    }

    #[test]
    fn sign_of_x_plus_y_root_2() {
        for (x, y, want) in [
            (0, 0, true),
            (3, -2, true), // 3 - 2.83
            (1, -1, false),
            (-1, 1, true),
            (-2, 1, false), // -2 + 1.41
            (-1, 0, false),
            (665_857, -470_832, true), // less than 0.000001 above 0
            (-665_857, 470_832, false),
        ] {
            assert_eq!(nonneg_sqrt2(x, y), want, "{x} {y}");
        }
    }

    #[test]
    fn strokes_of_a_pair() {
        assert_eq!(pair(97, 97), (13, 0));
        assert_eq!(pair(0, 1), (12, 1));
        assert_eq!(pair(0, 2), (12, 0));
        assert_eq!(pair(1, 2), (12, 1));
        assert_eq!(pair(0, 1_594_322), (0, 0));
    }

    #[test]
    fn extremes_and_ties() {
        let order = |a: Score, b: Score| a.best_first(&b);
        assert_eq!(order(score(312, 0, 24), score(0, 0, 1)), Ordering::Less);
        assert_eq!(order(score(0, 0, 1), score(0, 312, 24)), Ordering::Greater);
        assert_eq!(order(score(0, 0, 1), score(0, 0, 24)), Ordering::Equal);
        // Twice the strokes over four times the length is the same score.
        assert_eq!(order(score(26, 4, 4), score(13, 2, 1)), Ordering::Equal);
        assert_eq!(score(13, 0, 1).cosine(1), 1.0);
    }
}
