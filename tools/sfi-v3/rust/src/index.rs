//! The opened word index and its search.

use crate::blocks::Blocks;
use crate::error::{Corruption, Result, SfiError};
use crate::order::{coordinates, curve_key};
use crate::plane::{word_planes, CharInfo, Plane, PlaneTable, WordContext, MAX_WORD_LENGTH};
use crate::score::{pair, Score};
use crate::typed::{wrong_letters, LetterTree};
use crate::words::{Memo, Repeats};
use std::cmp::Ordering;
use std::collections::hash_map::Entry as Slot;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

pub const MAX_WORDS: u32 = 5_000_000;
/// Distinct (plane, character) pairs in one index: positions are 16-bit.
pub const MAX_ALPHABET: usize = 65_536;
pub const MAX_RESULTS: usize = 1_000;

/// A word and the language of its Latin letters and digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub word: String,
    pub language: &'static str,
}

/// One search result.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub word: String,
    pub language: &'static str,
    /// Strokes that are equal.
    pub equal: u32,
    /// Strokes that are 45 degrees apart.
    pub near: u32,
    /// 1 for the same letters in any language. For display only.
    pub cosine: f64,
}

/// One result of [`WordIndex::search_typed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedMatch {
    pub word: String,
    pub language: &'static str,
    /// Letters missing, extra or wrong, and neighbours swapped.
    pub mistakes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Letter {
    plane: Plane,
    character: char,
}

/// Words stored as 16-bit positions in a list of (plane, character) pairs.
#[derive(Debug, Clone)]
pub struct WordIndex {
    letters: Vec<Letter>,
    positions: Vec<u16>,
    /// Where each word ends in `positions`; it starts where the last ended.
    ends: Vec<u32>,
    languages: Vec<Plane>,
    blocks: Blocks,
    /// Made by the first search that needs it.
    tree: OnceLock<LetterTree>,
}

/// Collects words, checking each one.
pub(crate) struct Builder {
    table: &'static PlaneTable,
    index: WordIndex,
    known: HashMap<Letter, u16>,
    infos: Memo<char, CharInfo>,
    recent: Memo<Letter, u16>,
}

impl Builder {
    pub fn new(capacity: usize) -> Result<Self> {
        Ok(Self {
            table: PlaneTable::bundled()?,
            index: WordIndex {
                letters: Vec::new(),
                positions: Vec::new(),
                ends: Vec::with_capacity(capacity),
                languages: Vec::with_capacity(capacity),
                blocks: Blocks::default(),
                tree: OnceLock::new(),
            },
            known: HashMap::new(),
            infos: Memo::new(),
            recent: Memo::new(),
        })
    }

    pub fn push(&mut self, word: &[char], language: &str) -> Result<()> {
        let language = self
            .table
            .language(language)
            .ok_or(Corruption::UnknownLanguage)?;
        if word.len() > MAX_WORD_LENGTH {
            return Err(Corruption::WordTooLong.into());
        }
        let infos = word
            .iter()
            .map(|&c| {
                self.infos.get(c, c).or_else(|| {
                    let info = self.table.info(c)?;
                    self.infos.put(c, c, info);
                    Some(info)
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(Corruption::UnsupportedCharacter)?;
        let context = WordContext::new(language, &infos);
        for (&character, info) in word.iter().zip(infos) {
            let letter = Letter {
                plane: context.plane(info),
                character,
            };
            let position = self.position(letter)?;
            self.index.positions.push(position);
        }
        // At most 5,000,000 words of 24 characters: far below 2^32.
        self.index.ends.push(self.index.positions.len() as u32);
        self.index.languages.push(language);
        Ok(())
    }

    fn position(&mut self, letter: Letter) -> Result<u16> {
        if let Some(position) = self.recent.get(letter.character, letter) {
            return Ok(position);
        }
        let position = match self.known.entry(letter) {
            Slot::Occupied(known) => *known.get(),
            Slot::Vacant(free) => {
                let next = u16::try_from(self.index.letters.len())
                    .map_err(|_| Corruption::TooManyCharacters)?;
                self.index.letters.push(letter);
                *free.insert(next)
            }
        };
        self.recent.put(letter.character, letter, position);
        Ok(position)
    }

    pub fn finish(self) -> Result<WordIndex> {
        let mut index = self.index;
        let mut seen = Repeats::new(index.len());
        if !(0..index.len()).all(|i| seen.insert(i, |j| index.positions_of(j))) {
            return Err(Corruption::RepeatedWord.into());
        }
        index.blocks = Blocks::new(index.len(), |i| index.positions_of(i));
        Ok(index)
    }

    /// Forgets the last word.
    fn pop(&mut self) {
        self.index.languages.pop();
        self.index.ends.pop();
        let end = self.index.ends.last().map_or(0, |&e| e as usize);
        self.index.positions.truncate(end);
    }
}

#[derive(Clone, Copy)]
struct Candidate {
    word: usize,
    score: Score,
}

impl WordIndex {
    /// An index of (word, language) entries, ready to search or to seal. A
    /// word given again is kept once. Two entries are the same word if their
    /// characters are on the same planes; the first one wins. The words are
    /// stored in the order that makes searches fastest.
    pub fn build<W, L>(entries: impl IntoIterator<Item = (W, L)>) -> Result<Self>
    where
        W: AsRef<str>,
        L: AsRef<str>,
    {
        let mut builder = Builder::new(0)?;
        let mut seen = Repeats::new(0);
        for (word, language) in entries {
            word_planes(word.as_ref(), language.as_ref())?; // names what is wrong
            let word: Vec<char> = word.as_ref().chars().collect();
            builder
                .push(&word, language.as_ref())
                .map_err(|e| match e {
                    SfiError::BadContents(Corruption::TooManyCharacters) => {
                        SfiError::InvalidArgument(
                            "an index holds at most 65,536 different characters",
                        )
                    }
                    other => other,
                })?;
            let last = builder.index.len() - 1;
            if !seen.insert(last, |j| builder.index.positions_of(j)) {
                builder.pop();
            } else if builder.index.len() > MAX_WORDS as usize {
                return Err(SfiError::InvalidArgument(
                    "an index holds at most 5,000,000 words",
                ));
            }
        }
        if builder.index.is_empty() {
            return Err(SfiError::InvalidArgument(
                "an index needs at least one word",
            ));
        }
        Ok(builder.index.in_curve_order())
    }

    /// The same words, similar ones side by side. Ties keep their order.
    fn in_curve_order(&self) -> Self {
        let mut counts = vec![0u64; self.letters.len()];
        for &p in &self.positions {
            if let Some(n) = counts.get_mut(usize::from(p)) {
                *n += 1;
            }
        }
        // By character only: planes do not affect scores.
        let mut uses: BTreeMap<char, u64> = BTreeMap::new();
        for (letter, n) in self.letters.iter().zip(counts) {
            *uses.entry(letter.character).or_default() += n;
        }
        let steps = coordinates(&uses);
        let steps: Vec<u32> = self
            .characters()
            .map(|c| steps.get(&c).copied().unwrap_or_default())
            .collect();
        let mut order: Vec<(u64, usize)> = self
            .words()
            .enumerate()
            .map(|(i, word)| {
                let step = |&p: &u16| steps.get(usize::from(p)).copied().unwrap_or_default();
                (curve_key(&word.iter().map(step).collect::<Vec<_>>()), i)
            })
            .collect();
        order.sort_unstable(); // the word's number settles ties

        let mut out = Self {
            letters: self.letters.clone(),
            positions: Vec::with_capacity(self.positions.len()),
            ends: Vec::with_capacity(self.len()),
            languages: Vec::with_capacity(self.len()),
            blocks: Blocks::default(),
            tree: OnceLock::new(),
        };
        for (_, i) in order {
            out.positions.extend_from_slice(self.positions_of(i));
            out.ends.push(out.positions.len() as u32);
            out.languages.extend(self.languages.get(i));
        }
        out.blocks = Blocks::new(out.len(), |i| out.positions_of(i));
        out
    }

    /// The character of each (plane, character) pair, by position.
    pub(crate) fn characters(&self) -> impl Iterator<Item = char> + '_ {
        self.letters.iter().map(|l| l.character)
    }

    /// Each word's language, in file order.
    pub(crate) fn language_codes(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.languages.iter().copied()
    }

    /// Each word's positions, in file order.
    pub(crate) fn words(&self) -> impl Iterator<Item = &[u16]> {
        (0..self.len()).map(|i| self.positions_of(i))
    }

    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Never true for an opened file, which holds at least one word.
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Word `i` in file order.
    pub fn entry(&self, i: usize) -> Option<Entry> {
        let language = *self.languages.get(i)?;
        let word = self.letters_of(i).map(|l| l.character).collect();
        Some(Entry { word, language })
    }

    /// The `limit` (1-1000) words most similar to `word`, best first, in the
    /// order docs/index-format.md defines.
    pub fn search(&self, word: &str, language: &str, limit: usize) -> Result<Vec<Match>> {
        Ok(self.search_counted(word, language, limit)?.0)
    }

    /// [`Self::search`], and how many words it had to score.
    pub(crate) fn search_counted(
        &self,
        word: &str,
        language: &str,
        limit: usize,
    ) -> Result<(Vec<Match>, usize)> {
        if !(1..=MAX_RESULTS).contains(&limit) {
            return Err(SfiError::InvalidArgument("limit must be 1-1000"));
        }
        let query: Vec<Letter> = word_planes(word, language)?
            .into_iter()
            .zip(word.chars())
            .map(|(plane, character)| Letter { plane, character })
            .collect();
        let rows: Vec<Vec<(u32, u32)>> = query
            .iter()
            .map(|q| {
                self.letters
                    .iter()
                    .map(|l| pair(q.character.into(), l.character.into()))
                    .collect()
            })
            .collect();
        let order = |a: &Candidate, b: &Candidate| self.compare(a, b, &query);
        // Keeps up to twice the limit, and cuts back to the best when full.
        let mut found: Vec<Candidate> = Vec::with_capacity(2 * limit);
        let mut worst: Option<Candidate> = None;
        let mut scored = 0;
        for (bound, words) in self.blocks.best_first(&rows) {
            // The blocks come best first, so no later one can do better.
            if worst.is_some_and(|w| bound.best_first(&w.score).is_gt()) {
                break;
            }
            scored += words.len();
            for word in words {
                let score = self.score(word, &rows);
                let candidate = Candidate { word, score };
                if worst.is_some_and(|w| order(&candidate, &w).is_gt()) {
                    continue;
                }
                found.push(candidate);
                if found.len() == 2 * limit {
                    let (_, last, _) = found.select_nth_unstable_by(limit - 1, order);
                    worst = Some(*last);
                    found.truncate(limit);
                }
            }
        }
        found.sort_unstable_by(order);
        found.truncate(limit);
        let matches = found
            .iter()
            .filter_map(|c| {
                let Entry { word, language } = self.entry(c.word)?;
                Some(Match {
                    word,
                    language,
                    equal: c.score.equal,
                    near: c.score.near,
                    cosine: c.score.cosine(query.len()),
                })
            })
            .collect();
        Ok((matches, scored))
    }

    /// The `limit` (1-1000) words a person most likely meant when typing
    /// `word`, best first: fewest mistakes, then words with the query's first
    /// letter, then fewest wrong letters, then as in [`Self::search`].
    /// Language never changes the number of mistakes. The first call also
    /// builds the letter tree.
    pub fn search_typed(
        &self,
        word: &str,
        language: &str,
        limit: usize,
    ) -> Result<Vec<TypedMatch>> {
        if !(1..=MAX_RESULTS).contains(&limit) {
            return Err(SfiError::InvalidArgument("limit must be 1-1000"));
        }
        let query: Vec<Letter> = word_planes(word, language)?
            .into_iter()
            .zip(word.chars())
            .map(|(plane, character)| Letter { plane, character })
            .collect();
        let masks: Vec<u32> = self
            .characters()
            .map(|c| {
                let bits = (0..).zip(&query).filter(|(_, q)| q.character == c);
                bits.fold(0, |mask, (i, _)| mask | 1u32 << i)
            })
            .collect();
        let letters = |i| self.positions_of(i);
        let tree = self
            .tree
            .get_or_init(|| LetterTree::new(self.len(), letters));
        // Words with no mistakes first, then up to one, and so on, until there
        // are enough: every other word has more mistakes than all of these.
        let wanted = limit.min(self.len());
        let longest = MAX_WORD_LENGTH as u32; // no word is further away
        let mut near = Vec::new();
        for most in 0..=longest {
            near = tree.within(&masks, query.len(), most, letters);
            if near.len() >= wanted {
                break;
            }
        }
        let starts_alike = |i| {
            let first = self.positions_of(i).first();
            first
                .and_then(|&p| masks.get(usize::from(p)))
                .is_some_and(|m| m & 1 == 1)
        };
        // The cheap rules first, to leave few words for the others.
        let mut found: Vec<_> = near
            .into_iter()
            .map(|(i, mistakes)| ((mistakes, !starts_alike(i)), i))
            .collect();
        if found.len() > limit {
            let (_, &mut (worst, _), _) = found.select_nth_unstable(limit - 1);
            found.retain(|&(rank, _)| rank <= worst);
        }
        let mut found: Vec<_> = found
            .into_iter()
            .map(|(rank, i)| (rank, wrong_letters(&masks, query.len(), letters(i)), i))
            .collect();
        let order = |a: &((u32, bool), u32, usize), b: &((u32, bool), u32, usize)| {
            let rules = (a.0, a.1).cmp(&(b.0, b.1));
            rules.then_with(|| self.compare_ties(a.2, b.2, &query))
        };
        if found.len() > limit {
            found.select_nth_unstable_by(limit - 1, order);
            found.truncate(limit);
        }
        found.sort_unstable_by(order);
        Ok(found
            .iter()
            .filter_map(|&((mistakes, _), _, i)| {
                let Entry { word, language } = self.entry(i)?;
                Some(TypedMatch {
                    word,
                    language,
                    mistakes,
                })
            })
            .collect())
    }

    fn score(&self, i: usize, rows: &[Vec<(u32, u32)>]) -> Score {
        let positions = self.positions_of(i);
        let mut score = Score {
            len: positions.len() as u32,
            ..Score::default()
        };
        for (row, &p) in rows.iter().zip(positions) {
            if let Some((equal, near)) = row.get(usize::from(p)) {
                score.equal += equal;
                score.near += near;
            }
        }
        score
    }

    /// Two different words never compare equal: the same text is only
    /// listed twice when its language differs.
    fn compare(&self, a: &Candidate, b: &Candidate, query: &[Letter]) -> Ordering {
        a.score
            .best_first(&b.score)
            .then_with(|| self.compare_ties(a.word, b.word, query))
    }

    /// The query's own planes first, then by code point, then by language.
    fn compare_ties(&self, a: usize, b: usize, query: &[Letter]) -> Ordering {
        let off_plane = |i| {
            let pairs = self.letters_of(i).zip(query);
            pairs.filter(|(l, q)| l.plane != q.plane).count()
        };
        let text = |i| self.letters_of(i).map(|l| l.character);
        off_plane(a)
            .cmp(&off_plane(b))
            .then_with(|| text(a).cmp(text(b)))
            .then_with(|| self.languages.get(a).cmp(&self.languages.get(b)))
    }

    fn positions_of(&self, i: usize) -> &[u16] {
        let end = |i: usize| self.ends.get(i).map_or(0, |&e| e as usize);
        let start = i.checked_sub(1).map_or(0, end);
        self.positions.get(start..end(i)).unwrap_or_default()
    }

    fn letters_of(&self, i: usize) -> impl Iterator<Item = &Letter> {
        self.positions_of(i)
            .iter()
            .filter_map(|&p| self.letters.get(usize::from(p)))
    }
}
