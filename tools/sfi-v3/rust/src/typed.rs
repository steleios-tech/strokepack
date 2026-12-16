//! Search for mistyped words: counts missing, extra, wrong and swapped
//! letters, and walks a letter tree so that most words are never looked at.

use crate::plane::MAX_WORD_LENGTH;

/// The count against one start of a word. Bit i of each number stands for the
/// query's letter i, so one step handles the whole query (Hyyrö, "A bit-vector
/// algorithm for computing Levenshtein and Damerau edit distances", 2003).
#[derive(Debug, Clone, Copy, Default)]
struct State {
    /// The count rises by 1 from query letter i - 1 to i.
    up: u32,
    /// It falls by 1.
    down: u32,
    /// It is the same as one letter back in both words.
    same: u32,
    /// The last letter's mask.
    equal: u32,
    mistakes: u32,
}

impl State {
    fn start(query_len: usize) -> Self {
        Self {
            up: u32::MAX,
            mistakes: query_len as u32, // at most 24
            ..Self::default()
        }
    }

    /// `equal` has bit i set when the next letter is the query's letter i.
    fn step(self, equal: u32, last: u32) -> Self {
        let swapped = ((!self.same & equal) << 1) & self.equal;
        let carried = (equal & self.up).wrapping_add(self.up);
        let same = (carried ^ self.up) | equal | self.down | swapped;
        let rise = self.down | !(same | self.up);
        let fall = same & self.up;
        let mistakes = if rise & last != 0 {
            self.mistakes + 1
        } else if fall & last != 0 {
            self.mistakes - 1
        } else {
            self.mistakes
        };
        let rise = (rise << 1) | 1;
        Self {
            up: (fall << 1) | !(same | rise),
            down: rise & same,
            same,
            equal,
            mistakes,
        }
    }

    /// Whether some start of the query is within `limit` mistakes of the `k`
    /// letters read so far. If none is, no longer word can be either: the
    /// least count never falls as letters are added. Only starts of about
    /// `k` letters can qualify.
    fn can_stay(&self, k: u32, query_len: u32, limit: u32) -> bool {
        if k <= limit {
            return true; // against no letters at all
        }
        let mut at = k - limit;
        if at > query_len {
            return false;
        }
        let below = (1u32 << at) - 1; // at <= 24
        let mut count = k + (self.up & below).count_ones() - (self.down & below).count_ones();
        let end = query_len.min(k + limit);
        while count > limit {
            if at == end {
                return false;
            }
            count = count + (self.up >> at & 1) - (self.down >> at & 1);
            at += 1;
        }
        true
    }
}

/// The words in letter order, with the number of letters each one shares with
/// the word before it. Words that start alike are next to each other, so a
/// shared start is counted once, and one that already has too many mistakes
/// rules out all its words.
#[derive(Debug, Clone)]
pub(crate) struct LetterTree {
    words: Vec<Branch>,
}

#[derive(Debug, Clone, Copy)]
struct Branch {
    word: u32,
    shared: u8,
}

impl LetterTree {
    /// `word(i)` is word i's letters, for `count` words.
    pub fn new<'a>(count: usize, word: impl Fn(usize) -> &'a [u16]) -> Self {
        let mut order: Vec<u32> = (0..count as u32).collect(); // at most 5,000,000
        order.sort_unstable_by_key(|&i| word(i as usize));
        let mut last: &[u16] = &[];
        let words = order
            .into_iter()
            .map(|i| {
                let letters = word(i as usize);
                let same = last.iter().zip(letters).take_while(|(a, b)| a == b);
                let shared = same.count() as u8; // at most 24
                last = letters;
                Branch { word: i, shared }
            })
            .collect();
        Self { words }
    }

    /// Every word with at most `limit` mistakes against the query, as (word,
    /// mistakes). `masks` holds, for each letter, the query positions it has.
    pub fn within<'a>(
        &self,
        masks: &[u32],
        query_len: usize,
        limit: u32,
        word: impl Fn(usize) -> &'a [u16],
    ) -> Vec<(usize, u32)> {
        let last = 1u32 << (query_len - 1);
        let mut found = Vec::new();
        // The state after each letter of the current word, from 0 letters.
        let mut states = [State::start(query_len); MAX_WORD_LENGTH + 1];
        let mut dead = None;
        for branch in &self.words {
            // Too many mistakes already in the letters shared with a dropped word.
            if dead.is_some_and(|k| branch.shared >= k) {
                continue;
            }
            dead = None;
            let shared = usize::from(branch.shared);
            let i = branch.word as usize;
            let mut state = states.get(shared).copied().unwrap_or_default();
            let next = states.iter_mut().enumerate().skip(shared + 1);
            for (&letter, (k, slot)) in word(i).iter().skip(shared).zip(next) {
                let equal = masks.get(usize::from(letter)).copied().unwrap_or(0);
                state = state.step(equal, last);
                *slot = state;
                if !state.can_stay(k as u32, query_len as u32, limit) {
                    dead = Some(k as u8);
                    break;
                }
            }
            if dead.is_none() && state.mistakes <= limit {
                found.push((i, state.mistakes));
            }
        }
        found
    }
}

/// A mistake, in units that leave room for 24 wrong letters below it.
const MISTAKE: u32 = 32;

/// The fewest wrong letters among all the ways to explain a word with the
/// fewest mistakes: people drop, double and swap letters more often than they
/// replace them.
pub(crate) fn wrong_letters(masks: &[u32], query_len: usize, word: &[u16]) -> u32 {
    let mut before = [0u32; MAX_WORD_LENGTH + 1];
    let mut previous = [0u32; MAX_WORD_LENGTH + 1];
    for (cost, slot) in (0..).step_by(MISTAKE as usize).zip(&mut previous) {
        *slot = cost;
    }
    let mut last = 0;
    for (start, &letter) in (MISTAKE..).step_by(MISTAKE as usize).zip(word) {
        let equal = masks.get(usize::from(letter)).copied().unwrap_or(0);
        let mut row = [0u32; MAX_WORD_LENGTH + 1];
        let mut left = start;
        let mut two_back = None;
        let cells = previous.iter().zip(previous.iter().skip(1)).zip(&before);
        let [first, rest @ ..] = &mut row;
        *first = start;
        for (i, (slot, ((&across, &up), &swap))) in rest.iter_mut().zip(cells).enumerate() {
            let bit = 1u32 << i;
            let wrong = if equal & bit == 0 { MISTAKE + 1 } else { 0 };
            let mut best = (across + wrong).min(up + MISTAKE).min(left + MISTAKE);
            if let Some(cost) = two_back {
                if equal & (bit >> 1) != 0 && last & bit != 0 {
                    best = best.min(cost + MISTAKE);
                }
            }
            two_back = Some(swap);
            left = best;
            *slot = best;
        }
        before = previous;
        previous = row;
        last = equal;
    }
    previous.get(query_len).map_or(0, |cost| cost % MISTAKE)
}
