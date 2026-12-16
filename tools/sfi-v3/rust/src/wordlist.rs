//! Word lists: UTF-8 text, one word per line or `word<TAB>language`.

use crate::error::{Result, SfiError};
use crate::plane::{word_planes, MAX_WORD_LENGTH};

/// Check a word list's size against this before reading it into memory.
pub const MAX_WORD_LIST_BYTES: u64 = 512 * 1024 * 1024;

/// The entries of a word list, for [`crate::WordIndex::build`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WordList<'a> {
    /// Each word and its language.
    pub entries: Vec<(&'a str, &'a str)>,
    /// How many words were left out because they have over 24 characters.
    pub too_long: usize,
}

/// Reads a word list. `language` is for lines that name none. Empty lines
/// are ignored. Any other bad line is an error that gives its number.
pub fn parse_word_list<'a>(text: &'a [u8], language: &'a str) -> Result<WordList<'a>> {
    let text = std::str::from_utf8(text)
        .map_err(|_| SfiError::InvalidArgument("word list is not valid UTF-8"))?;
    let mut list = WordList {
        entries: Vec::new(),
        too_long: 0,
    };
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let bad = |reason| SfiError::WordList {
            line: i + 1,
            reason,
        };
        let mut fields = line.split('\t');
        let word = fields.next().unwrap_or_default();
        let own = fields.next().unwrap_or(language);
        if word.chars().count() > MAX_WORD_LENGTH {
            list.too_long += 1;
            continue;
        }
        if fields.next().is_some() {
            return Err(bad("too many tabs"));
        }
        match word_planes(word, own) {
            Ok(_) => list.entries.push((word, own)),
            Err(SfiError::InvalidArgument(reason)) => return Err(bad(reason)),
            Err(other) => return Err(other),
        }
    }
    Ok(list)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn good_lists() {
        let long = format!("{}\n{}", "a".repeat(24), "🚀".repeat(25));
        let text = format!("\u{FEFF}chat\tfr\r\nchat\n\n\r\nशांति\n{long}");
        let list = parse_word_list(text.as_bytes(), "en").unwrap();
        let a24 = "a".repeat(24);
        let want = [("chat", "fr"), ("chat", "en"), ("शांति", "en"), (&a24, "en")];
        assert_eq!(list.entries, want);
        assert_eq!(list.too_long, 1);
        assert!(parse_word_list(b"", "en").unwrap().entries.is_empty());
    }

    #[test]
    fn bad_lists_name_the_line() {
        for (text, language, line, reason) in [
            ("fine\n\nnot fine", "en", 3, "unsupported character"),
            ("a\ten\tx", "en", 1, "too many tabs"),
            ("a\n\ten", "en", 2, "1-24 characters"),
            ("a\txx", "en", 1, "unknown language"),
            ("a\t", "en", 1, "unknown language"),
            ("a", "EN", 1, "unknown language"),
            ("a\rb", "en", 1, "unsupported character"),
            ("a\n b", "en", 2, "unsupported character"),
        ] {
            let error = parse_word_list(text.as_bytes(), language).unwrap_err();
            let message = error.to_string();
            assert!(message.starts_with(&format!("word list line {line}: ")));
            assert!(message.contains(reason), "{message}");
        }
        assert!(parse_word_list(b"caf\xe9", "en").is_err());
    }
}
