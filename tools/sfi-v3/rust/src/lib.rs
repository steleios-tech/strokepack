//! Builds, opens and searches sealed word indexes (SFI version 3,
//! `docs/index-format.md`).
//!
//! Opening checks the header, then the tag in constant time, and only then decrypts.
//! Every decrypted field is validated too. Searches rank words exactly as
//! the TypeScript implementation does.
//!
//! ```no_run
//! # fn demo(key_text: &[u8]) -> Result<(), sfi::SfiError> {
//! let key = sfi::parse_key_file(key_text)?;
//! let words = sfi::WordIndex::build([("chat", "fr"), ("cat", "en")])?;
//! let file = sfi::seal_index(&words, &key, sfi::Suite::Sha384)?;
//! let index = sfi::open_index(&file, &key)?;
//! for hit in index.search("chat", "fr", 5)? {
//!     println!("{:.4} {} {}", hit.cosine, hit.word, hit.language);
//! }
//! # Ok(()) }
//! ```

mod blocks;
mod cipher;
mod error;
mod file;
mod index;
mod key;
mod order;
mod plane;
mod score;
mod seal;
mod suite;
mod trits;
mod typed;
mod wordlist;
mod words;

pub use cipher::IndexCipher;
pub use error::{Corruption, HeaderError, SfiError};
pub use file::{
    info, open_index, SealedInfo, HEADER_BYTES, MAX_FILE_BYTES, MAX_TRITS, NONCE_BYTES,
};
pub use index::{Entry, Match, TypedMatch, WordIndex, MAX_ALPHABET, MAX_RESULTS, MAX_WORDS};
pub use key::{parse_key_file, MasterKey, MAX_KEY_FILE_BYTES};
pub use plane::{word_planes, MAX_WORD_LENGTH};
pub use seal::seal_index;
pub use suite::Suite;
pub use trits::{pack_trits, unpack_trits, STROKES};
pub use wordlist::{parse_word_list, WordList, MAX_WORD_LIST_BYTES};
