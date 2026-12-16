//! Words in runs of 256, with a score per run that none of its words can
//! beat. A search skips a run that cannot reach the results. Skipping never
//! changes them (proved in formal/Formal/DonutBlocks.lean).

use crate::plane::MAX_WORD_LENGTH;
use crate::score::Score;
use std::ops::Range;

pub(crate) const BLOCK_SIZE: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub words: Range<usize>,
    /// Bit L - 1 is set when a word of length L is in the block.
    lengths: u32,
    /// Where each position's characters start in `Blocks::members`; the last
    /// list ends at the last entry.
    starts: [u32; MAX_WORD_LENGTH + 1],
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Blocks {
    /// The distinct characters at each position of each block.
    members: Vec<u16>,
    blocks: Vec<Block>,
}

impl Blocks {
    /// `word(i)` gives word `i` as positions in the list of characters.
    pub fn new<'a>(count: usize, word: impl Fn(usize) -> &'a [u16]) -> Self {
        let mut out = Self::default();
        let mut list: Vec<u16> = Vec::with_capacity(BLOCK_SIZE);
        for first in (0..count).step_by(BLOCK_SIZE) {
            let words = first..count.min(first + BLOCK_SIZE);
            // A word has 1 to 24 characters.
            let lengths = words
                .clone()
                .fold(0, |bits, i| bits | 1 << (word(i).len() as u32 - 1));
            let start = out.members.len() as u32; // at most the words' characters
            let mut starts = [start; MAX_WORD_LENGTH + 1];
            for (k, end) in starts.iter_mut().skip(1).enumerate() {
                list.clear();
                list.extend(words.clone().filter_map(|i| word(i).get(k)));
                list.sort_unstable();
                list.dedup();
                out.members.extend_from_slice(&list);
                *end = out.members.len() as u32;
            }
            out.blocks.push(Block {
                words,
                lengths,
                starts,
            });
        }
        out
    }

    /// Every block with a score at least as good as any of its words', best
    /// first. `rows` has the strokes each query character shares with each
    /// character of the index.
    pub fn best_first(&self, rows: &[Vec<(u32, u32)>]) -> Vec<(Score, Range<usize>)> {
        let mut out: Vec<_> = self
            .blocks
            .iter()
            .map(|b| (self.bound(b, rows), b.words.clone()))
            .collect();
        out.sort_unstable_by(|(a, v), (b, w)| a.best_first(b).then(v.start.cmp(&w.start)));
        out
    }

    /// The best pair at each position, as if one word had them all, at the
    /// length that scores best.
    fn bound(&self, block: &Block, rows: &[Vec<(u32, u32)>]) -> Score {
        let mut bound: Option<Score> = None;
        let mut sum = Score::default();
        for (k, ends) in block.starts.windows(2).enumerate() {
            let &[start, end] = ends else { break };
            if let Some(row) = rows.get(k) {
                let members = self.members.get(start as usize..end as usize);
                let (equal, near) = members
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|&m| row.get(usize::from(m)).copied())
                    .max_by_key(|&(equal, near)| pair_weight(equal, near))
                    .unwrap_or_default();
                sum.equal += equal;
                sum.near += near;
            }
            sum.len = k as u32 + 1;
            if block.lengths >> k & 1 == 1 && bound.is_none_or(|b| sum.best_first(&b).is_lt()) {
                bound = Some(sum);
            }
        }
        bound.unwrap_or_default()
    }
}

/// Orders one pair of characters exactly as equal + near / sqrt(2) does: with
/// at most 13 strokes, 29/41 is close enough (checked below for every pair).
fn pair_weight(equal: u32, near: u32) -> u32 {
    41 * equal + 29 * near
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_weight_orders_every_pair_exactly() {
        let pairs = || (0..=13).flat_map(|m| (0..=13 - m).map(move |a| (m, a)));
        assert_eq!(pairs().count(), 105);
        for (m, a) in pairs() {
            for (n, b) in pairs() {
                let score = |equal, near| Score {
                    equal,
                    near,
                    len: 1,
                };
                let want = score(n, b).best_first(&score(m, a));
                assert_eq!(pair_weight(m, a).cmp(&pair_weight(n, b)), want);
            }
        }
    }
}
