//! Typed errors. Nothing here ever carries key material.

use std::fmt;

/// The message for every failure after the header (spec §5: no oracle).
pub const DAMAGED: &str = "wrong key or damaged index file";

/// Header problems: visible without the key, so they may be specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    WrongMagic,
    UnknownVersion(u8),
    UnknownSuite(u8),
    TooShort,
    BadLanguage,
    BadWordCount,
    StreamTooLong,
    LengthMismatch,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongMagic => f.write_str("wrong magic"),
            Self::UnknownVersion(v) => write!(f, "unknown version {v}"),
            Self::UnknownSuite(s) => write!(f, "unknown cipher suite {s}"),
            Self::TooShort => f.write_str("too short"),
            Self::BadLanguage => f.write_str("bad language"),
            Self::BadWordCount => f.write_str("bad word count"),
            Self::StreamTooLong => f.write_str("stroke stream too long"),
            Self::LengthMismatch => f.write_str("length does not match the header"),
        }
    }
}

/// Why an authenticated stream was refused. Only reachable with the right
/// key (the tag is checked first); displayed as the single [`DAMAGED`]
/// message, kept as a variant for programmatic diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Corruption {
    /// HMAC tag mismatch: wrong key or modified file.
    Tag,
    ByteNotTritGroup,
    NonZeroPadding,
    StreamEndsEarly,
    AlphabetNotSorted,
    AlphabetOffPlane,
    WordTooLong,
    PositionBeyondAlphabet,
    TrailingStrokes,
    RepeatedWord,
    KeystreamExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfiError {
    /// The key file is not 64 hex characters (+ optional line ending).
    KeyFile,
    /// A cipher suite name that is not supported.
    UnknownSuiteName,
    /// Not a sealed index (header checks, before the tag).
    NotSealedIndex(HeaderError),
    /// Anything after the header: tag failure or invalid decrypted stream.
    Damaged(Corruption),
    /// A bad argument to a search or helper (limit, query, lengths).
    InvalidArgument(&'static str),
}

impl fmt::Display for SfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyFile => f.write_str("key file must hold 64 hex characters"),
            Self::UnknownSuiteName => f.write_str("cipher must be one of: aes-256-ctr, chacha20"),
            Self::NotSealedIndex(h) => write!(f, "not a sealed index: {h}"),
            Self::Damaged(_) => f.write_str(DAMAGED),
            Self::InvalidArgument(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SfiError {}

pub(crate) type Result<T> = std::result::Result<T, SfiError>;
