//! Helpers that keep building and opening an index fast: both meet the same
//! few characters, and look for repeats, millions of times.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

/// Remembers the last answer for each of 256 groups of characters, so a
/// common character is looked up once. `K` says exactly what was asked.
pub(crate) struct Memo<K, V> {
    slots: Vec<Option<(K, V)>>,
}

impl<K: Copy + PartialEq, V: Copy> Memo<K, V> {
    pub fn new() -> Self {
        Self {
            slots: vec![None; 256],
        }
    }

    pub fn get(&self, character: char, key: K) -> Option<V> {
        let slot = self.slots.get(u32::from(character) as usize % 256)?;
        slot.filter(|(k, _)| *k == key).map(|(_, v)| v)
    }

    pub fn put(&mut self, character: char, key: K, value: V) {
        if let Some(slot) = self.slots.get_mut(u32::from(character) as usize % 256) {
            *slot = Some((key, value));
        }
    }
}

/// Finds repeated words, as numbers. The multiplier is random, so a word list
/// cannot be written to make every word collide; it never affects the result,
/// because words with equal hashes are still compared.
pub(crate) struct Repeats {
    /// Hash, and word number + 1 or 0 for empty. At most half full; a power of 2.
    slots: Vec<(u32, u32)>,
    len: usize,
    multiplier: u32,
}

impl Repeats {
    pub fn new(words: usize) -> Self {
        Self {
            slots: vec![(0, 0); (words.max(128) * 2).next_power_of_two()],
            len: 0,
            multiplier: RandomState::new().hash_one(0) as u32 | 1,
        }
    }

    /// Adds word number `i`, or returns false if it equals an earlier one.
    /// `word(j)` gives the letters of any word added so far, and of `i`.
    pub fn insert<'a>(&mut self, i: usize, word: impl Fn(usize) -> &'a [u16]) -> bool {
        if (self.len + 1) * 2 > self.slots.len() {
            self.grow();
        }
        let letters = word(i);
        let hash = letters.iter().fold(letters.len() as u32, |h, &p| {
            h.wrapping_mul(self.multiplier)
                .wrapping_add(u32::from(p) + 1)
        });
        let hash = (hash ^ (hash >> 16)).wrapping_mul(0x9e37_79b1);
        let mask = self.slots.len() - 1;
        let mut at = hash as usize & mask;
        while let Some(slot) = self.slots.get_mut(at) {
            match *slot {
                (_, 0) => {
                    *slot = (hash, i as u32 + 1); // at most 5,000,001 words
                    self.len += 1;
                    break;
                }
                (h, held) if h == hash && word(held as usize - 1) == letters => return false,
                _ => at = (at + 1) & mask,
            }
        }
        true
    }

    fn grow(&mut self) {
        let size = self.slots.len() * 2;
        let old = std::mem::replace(&mut self.slots, vec![(0, 0); size]);
        for entry in old.into_iter().filter(|&(_, held)| held != 0) {
            let mut at = entry.0 as usize & (size - 1);
            while let Some(slot) = self.slots.get_mut(at) {
                if slot.1 == 0 {
                    *slot = entry;
                    break;
                }
                at = (at + 1) & (size - 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn repeats_are_found_through_many_growths() {
        let mut seed = 1u32;
        let mut next = |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) % n
        };
        let mut words: Vec<Vec<u16>> = Vec::new();
        let mut known = HashSet::new();
        let mut repeats = Repeats::new(0);
        for _ in 0..50_000 {
            let length = 1 + next(6);
            words.push((0..length).map(|_| next(9) as u16).collect());
            let i = words.len() - 1;
            let fresh = repeats.insert(i, |j| words[j].as_slice());
            assert_eq!(fresh, known.insert(words[i].clone()));
            if !fresh {
                words.pop();
            }
        }
        assert!(known.len() > 10_000);
    }

    #[test]
    fn a_memo_never_mixes_up_characters() {
        let mut memo = Memo::new();
        memo.put('a', 'a', 1);
        let twin = char::from_u32(u32::from('a') + 256).unwrap();
        assert_eq!(memo.get('a', 'a'), Some(1));
        assert_eq!(memo.get(twin, twin), None);
        memo.put(twin, twin, 2);
        assert_eq!(memo.get('a', 'a'), None);
        assert_eq!(memo.get(twin, twin), Some(2));
    }
}
