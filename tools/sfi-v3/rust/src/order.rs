//! The order a builder stores words in (docs/index-format.md, "Word order").
//! Similar words sit together, so a search can skip more blocks.

use std::collections::BTreeMap;

/// Leading characters that place a word; its length is one coordinate more.
const CHARACTERS: usize = 5;
const DIMENSIONS: usize = CHARACTERS + 1;
const BITS: u32 = 8;
/// Coordinates the characters are spread over.
const STEPS: u64 = 16;

/// A coordinate from 1 to [`STEPS`] for each character, in code point order.
/// `uses` counts each one over all words.
pub(crate) fn coordinates(uses: &BTreeMap<char, u64>) -> BTreeMap<char, u32> {
    let total: u64 = uses.values().sum();
    let mut before = 0;
    uses.iter()
        .map(|(&c, &n)| {
            let step = STEPS * (2 * before + n) / (2 * total); // below STEPS
            before += n;
            (c, step as u32 + 1)
        })
        .collect()
}

/// Where a word lies on the curve, from its characters' coordinates.
pub(crate) fn curve_key(characters: &[u32]) -> u64 {
    let mut point = [0; DIMENSIONS];
    for (p, &c) in point.iter_mut().zip(characters.iter().take(CHARACTERS)) {
        *p = c;
    }
    let [.., last] = &mut point;
    *last = characters.len() as u32 * 10; // at most 240
    hilbert(point)
}

/// Position of a point on the Hilbert curve: John Skilling, "Programming the
/// Hilbert curve", AIP Conf. Proc. 707 (2004).
fn hilbert(mut x: [u32; DIMENSIONS]) -> u64 {
    for bit in (1..BITS).rev() {
        let low = (1 << bit) - 1;
        let [mut first, ..] = x;
        for (i, v) in x.iter_mut().enumerate() {
            // The first coordinate is also the one being changed.
            let own = if i == 0 { first } else { *v };
            if own >> bit & 1 == 1 {
                first ^= low;
            } else {
                let t = (first ^ own) & low;
                first ^= t;
                if i > 0 {
                    *v ^= t;
                }
            }
        }
        let [start, ..] = &mut x;
        *start = first;
    }
    let mut previous = 0;
    for v in &mut x {
        *v ^= previous;
        previous = *v;
    }
    let turn = (1..BITS)
        .filter(|bit| previous >> bit & 1 == 1)
        .fold(0, |t, bit| t ^ ((1 << bit) - 1));
    (0..BITS).rev().fold(0, |key, bit| {
        x.iter()
            .fold(key, |key, v| key << 1 | u64::from((v ^ turn) >> bit & 1))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coordinates_follow_code_points_and_use() {
        let uses = BTreeMap::from([('a', 8), ('b', 1), ('c', 7)]);
        let want = BTreeMap::from([('a', 5), ('b', 9), ('c', 13)]);
        assert_eq!(coordinates(&uses), want);
        // Every coordinate is in 1-16, even for a character used once in many.
        let uses = (0..1_000).map(|i| (char::from_u32(0x4E00 + i).unwrap(), 1));
        let all = coordinates(&uses.collect());
        assert_eq!(all.values().min(), Some(&1));
        assert_eq!(all.values().max(), Some(&16));
    }

    #[test]
    fn neighbours_on_the_curve_are_neighbours_in_space() {
        let mut cells = Vec::new();
        for i in 0..1 << 12 {
            let at = |k: u32| (i >> (2 * k)) & 3;
            let point = [at(0), at(1), at(2), at(3), at(4), at(5)];
            cells.push((hilbert(point), point));
        }
        cells.sort();
        // A corner cube of the curve is walked without a jump.
        for (k, pair) in cells.windows(2).enumerate() {
            let [(i, p), (j, q)] = pair else { panic!() };
            assert_eq!((*i, *j), (k as u64, k as u64 + 1));
            let steps: u32 = p.iter().zip(q).map(|(a, b)| a.abs_diff(*b)).sum();
            assert_eq!(steps, 1);
        }
        assert!(hilbert([255; 6]) < 1 << 48);
    }
}
