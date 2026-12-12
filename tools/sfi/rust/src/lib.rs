//! Reader for the Sealed Flat Index (SFI v2) file format (`docs/sfi/README.md`).
//!
//! Opens an SFI file in memory (header checks, constant-time tag check,
//! then decryption and full validation) and searches it with the exact
//! integer ranking of spec §6. Both cipher suites are supported:
//! AES-256-CTR (id 1) and ChaCha20 (id 2).
//!
//! ```no_run
//! # fn demo(key_text: &[u8], file: &[u8]) -> Result<(), sfi::SfiError> {
//! let key = sfi::parse_key_file(key_text)?;
//! let opened = sfi::open_index(file, &key)?;
//! for m in opened.index.nearest("cat", 5)? {
//!     println!("{} {} {}", m.word, m.m, m.a);
//! }
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]

mod cipher;
mod error;
mod file;
mod index;
mod key;
mod plane;
mod suite;
mod trits;

pub use cipher::{SurfaceCipher, MAX_TAG_BYTES};
pub use error::{Corruption, HeaderError, SfiError};
pub use file::{open_index, OpenedIndex, MAX_TRITS, MAX_WORDS, NONCE_BYTES};
pub use index::{FlatIndex, Match, MAX_LIMIT, MAX_WORD_LENGTH};
pub use key::{parse_key_file, MasterKey};
pub use plane::on_language_plane;
pub use suite::{CipherSuite, KeystreamSource, SuiteHash};
pub use trits::{pack_trits, stroke_digits, unpack_trits, STROKES};
