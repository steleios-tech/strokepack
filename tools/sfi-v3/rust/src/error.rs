//! Typed errors. Nothing here ever carries key material.

use std::fmt;

/// Header problems: visible without the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    TooShort,
    WrongMagic,
    UnsupportedVersion(u8),
    UnknownSuite(u8),
    BadWordCount,
    StreamTooLong,
    LengthMismatch,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("too short"),
            Self::WrongMagic => f.write_str("wrong magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            Self::UnknownSuite(s) => write!(f, "unknown cipher suite {s}"),
            Self::BadWordCount => f.write_str("bad word count"),
            Self::StreamTooLong => f.write_str("stroke stream too long"),
            Self::LengthMismatch => f.write_str("length does not match the header"),
        }
    }
}

/// What a faulty writer got wrong. Only reachable when the tag is good, so
/// naming it tells nothing to someone without the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Corruption {
    ByteNotTritGroup,
    NonZeroPadding,
    EndsEarly,
    BadLanguageCode,
    LanguagesNotInOrder,
    TooManyCharacters,
    BadCharacterList,
    BadLanguageNumber,
    WordTooLong,
    BadCharacterNumber,
    StrokesLeftOver,
    UnknownLanguage,
    UnsupportedCharacter,
    RepeatedWord,
}

impl fmt::Display for Corruption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ByteNotTritGroup => "a byte is not a packed trit group",
            Self::NonZeroPadding => "padding is not zero",
            Self::EndsEarly => "stroke stream ends early",
            Self::BadLanguageCode => "bad language code",
            Self::LanguagesNotInOrder => "languages are not in order",
            Self::TooManyCharacters => "too many characters",
            Self::BadCharacterList => "bad character list",
            Self::BadLanguageNumber => "bad language number",
            Self::WordTooLong => "word is too long",
            Self::BadCharacterNumber => "bad character number",
            Self::StrokesLeftOver => "strokes left over",
            Self::UnknownLanguage => "unknown language",
            Self::UnsupportedCharacter => "unsupported character",
            Self::RepeatedWord => "repeats a word",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfiError {
    /// The key file is not 64 hex characters (+ optional line ending).
    KeyFile,
    /// Not a sealed index (header checks, before the tag).
    NotSealedIndex(HeaderError),
    /// The tag does not match. Wrong key and damage look the same.
    WrongKeyOrDamaged,
    /// The tag is good but the contents break the format.
    BadContents(Corruption),
    /// A bad argument to a build, a search or a helper.
    InvalidArgument(&'static str),
    /// A bad line in a word list.
    WordList { line: usize, reason: &'static str },
    /// The operating system gave no random bytes, so nothing can be sealed.
    NoRandomness,
}

impl fmt::Display for SfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyFile => f.write_str("key file must hold 64 hex characters"),
            Self::NotSealedIndex(h) => write!(f, "not a sealed index: {h}"),
            Self::WrongKeyOrDamaged => f.write_str("wrong key or damaged index file"),
            Self::BadContents(c) => write!(f, "index file: {c}"),
            Self::InvalidArgument(msg) => f.write_str(msg),
            Self::WordList { line, reason } => write!(f, "word list line {line}: {reason}"),
            Self::NoRandomness => f.write_str("no random bytes from the operating system"),
        }
    }
}

impl std::error::Error for SfiError {}

impl From<Corruption> for SfiError {
    fn from(c: Corruption) -> Self {
        Self::BadContents(c)
    }
}

impl From<HeaderError> for SfiError {
    fn from(h: HeaderError) -> Self {
        Self::NotSealedIndex(h)
    }
}

pub(crate) type Result<T> = std::result::Result<T, SfiError>;
