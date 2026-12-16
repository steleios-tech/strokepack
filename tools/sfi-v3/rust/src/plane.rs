//! Which plane each character of a word is on, from the shared table
//! `planes.txt` rather than this machine's Unicode data.

use crate::error::{Result, SfiError};
use std::sync::OnceLock;

/// Longest word and query, in characters.
pub const MAX_WORD_LENGTH: usize = 24;

const TABLE: &str = include_str!("../planes.txt");

/// A plane's code, such as "en" or "emoji".
pub(crate) type Plane = &'static str;

#[derive(Debug, Clone, Copy)]
enum Rule {
    Fixed(Plane),
    Latin,
    Han,
    Arabic,
    Cyrillic,
}

/// What a character decides about the shared scripts in its word.
#[derive(Debug, Clone, Copy)]
enum Mark {
    None,
    Japanese,
    Urdu,
    Persian,
    Ukrainian,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CharInfo {
    rule: Rule,
    mark: Mark,
}

struct Range {
    first: u32,
    last: u32,
    info: CharInfo,
}

pub(crate) struct PlaneTable {
    languages: Vec<Plane>,
    /// Ascending, without overlaps.
    ranges: Vec<Range>,
}

impl PlaneTable {
    /// The table built into this crate; parsed once.
    pub fn bundled() -> Result<&'static Self> {
        static PARSED: OnceLock<Option<PlaneTable>> = OnceLock::new();
        PARSED
            .get_or_init(|| Self::parse(TABLE))
            .as_ref()
            .ok_or(SfiError::InvalidArgument(
                "the built-in plane table is broken",
            ))
    }

    fn parse(text: &'static str) -> Option<Self> {
        let mut lines = text.lines().filter(|l| !l.starts_with('#'));
        let languages: Vec<_> = lines
            .next()?
            .strip_prefix("languages ")?
            .split(' ')
            .collect();
        let ranges = lines.map(parse_range).collect::<Option<Vec<_>>>()?;
        let ordered = ranges.iter().all(|r| r.first <= r.last)
            && ranges
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.last < b.first));
        (ordered && !ranges.is_empty()).then_some(Self { languages, ranges })
    }

    pub fn language(&self, code: &str) -> Option<Plane> {
        self.languages.iter().copied().find(|&l| l == code)
    }

    /// `None` for a character that no word may hold.
    pub fn info(&self, c: char) -> Option<CharInfo> {
        let cp = u32::from(c);
        let at = self.ranges.partition_point(|r| r.last < cp);
        let range = self.ranges.get(at)?;
        (range.first <= cp).then_some(range.info)
    }
}

fn parse_range(line: &'static str) -> Option<Range> {
    let fields: Vec<_> = line.split(' ').collect();
    let [first, last, rule, mark] = fields.as_slice() else {
        return None;
    };
    let hex = |s| u32::from_str_radix(s, 16).ok();
    let rule = match *rule {
        "*latin" => Rule::Latin,
        "*han" => Rule::Han,
        "*arabic" => Rule::Arabic,
        "*cyrillic" => Rule::Cyrillic,
        other if other.starts_with('*') => return None,
        code => Rule::Fixed(code),
    };
    let mark = match *mark {
        "-" => Mark::None,
        "ja" => Mark::Japanese,
        "ur" => Mark::Urdu,
        "fa" => Mark::Persian,
        "uk" => Mark::Ukrainian,
        _ => return None,
    };
    Some(Range {
        first: hex(first)?,
        last: hex(last)?,
        info: CharInfo { rule, mark },
    })
}

/// The planes one word's rules stand for.
pub(crate) struct WordContext {
    language: Plane,
    han: Plane,
    arabic: Plane,
    cyrillic: Plane,
}

impl WordContext {
    pub fn new(language: Plane, word: &[CharInfo]) -> Self {
        let mut context = Self {
            language,
            han: "zh",
            arabic: "ar",
            cyrillic: "ru",
        };
        for info in word {
            match info.mark {
                Mark::None => {}
                Mark::Japanese => context.han = "ja",
                Mark::Urdu => context.arabic = "ur",
                Mark::Persian if context.arabic == "ur" => {}
                Mark::Persian => context.arabic = "fa",
                Mark::Ukrainian => context.cyrillic = "uk",
            }
        }
        context
    }

    pub fn plane(&self, info: CharInfo) -> Plane {
        match info.rule {
            Rule::Fixed(plane) => plane,
            Rule::Latin => self.language,
            Rule::Han => self.han,
            Rule::Arabic => self.arabic,
            Rule::Cyrillic => self.cyrillic,
        }
    }
}

/// The plane of each character of `word`, whose own language is `language`.
pub fn word_planes(word: &str, language: &str) -> Result<Vec<&'static str>> {
    let table = PlaneTable::bundled()?;
    let language = table
        .language(language)
        .ok_or(SfiError::InvalidArgument("unknown language"))?;
    if !(1..=MAX_WORD_LENGTH).contains(&word.chars().count()) {
        return Err(SfiError::InvalidArgument(
            "word must be 1-24 characters long",
        ));
    }
    let infos = word
        .chars()
        .map(|c| table.info(c))
        .collect::<Option<Vec<_>>>()
        .ok_or(SfiError::InvalidArgument(
            "unsupported character in word: no whitespace, controls or unassigned code points",
        ))?;
    let context = WordContext::new(language, &infos);
    Ok(infos.into_iter().map(|i| context.plane(i)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_tables_are_refused() {
        assert!(PlaneTable::parse("# x\nlanguages en fr\n61 7a *latin -\n").is_some());
        for bad in [
            "",
            "languages en",
            "61 7a *latin -",
            "languages en\n7a 61 *latin -",
            "languages en\n61 7a *latin -\n7a 7b special -",
            "languages en\n61 7a *greek -",
            "languages en\n61 7a *latin xx",
            "languages en\n61 7a *latin",
            "languages en\n61 7a *latin - more",
            "languages en\nzz 7a *latin -",
        ] {
            assert!(PlaneTable::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn shared_scripts_follow_the_word() {
        let planes = |w, l| word_planes(w, l).unwrap();
        assert_eq!(
            planes("a1+🚀!", "de"),
            ["de", "de", "math", "emoji", "special"]
        );
        assert_eq!(planes("和", "en"), ["zh"]);
        assert_eq!(planes("和の", "en"), ["ja", "ja"]);
        assert_eq!(planes("س", "en"), ["ar"]);
        assert_eq!(planes("سپ", "en"), ["fa", "fa"]);
        assert_eq!(planes("سپٹ", "en"), ["ur"; 3]);
        assert_eq!(planes("ٹپس", "en"), ["ur"; 3]);
        assert_eq!(planes("мі", "en"), ["uk", "uk"]);
        assert_eq!(planes("м", "en"), ["ru"]);
    }

    #[test]
    fn bad_words_and_languages_are_refused() {
        for word in ["", "a b", "a\n", "\u{0378}", "\u{FFFF}", &"a".repeat(25)] {
            assert!(word_planes(word, "en").is_err(), "{word:?}");
        }
        for language in ["", "xx", "EN", "emoji", "*latin"] {
            assert!(word_planes("a", language).is_err(), "{language:?}");
        }
        assert!(word_planes(&"🚀".repeat(24), "en").is_ok());
    }
}
