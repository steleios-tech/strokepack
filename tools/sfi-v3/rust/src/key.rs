//! Key file parsing.

use crate::error::{Result, SfiError};
use std::fmt;

/// Check a key file's size against this before reading it.
pub const MAX_KEY_FILE_BYTES: u64 = 128;

/// The 32-byte master key. `Debug` never prints the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        // Best effort without `unsafe`/extra crates: the compiler may elide it.
        self.0 = [0; 32];
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Exactly 64 hex characters, optionally followed by one `\n` or `\r\n`.
pub fn parse_key_file(text: &[u8]) -> Result<MasterKey> {
    if text.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(SfiError::KeyFile);
    }
    let body = text
        .strip_suffix(b"\r\n")
        .or_else(|| text.strip_suffix(b"\n"))
        .unwrap_or(text);
    if body.len() != 64 {
        return Err(SfiError::KeyFile);
    }
    let mut key = [0u8; 32];
    for (out, pair) in key.iter_mut().zip(body.chunks_exact(2)) {
        let (hi, lo) = match pair {
            [h, l] => (hex_value(*h), hex_value(*l)),
            _ => (None, None),
        };
        match (hi, lo) {
            (Some(h), Some(l)) => *out = (h << 4) | l,
            _ => return Err(SfiError::KeyFile),
        }
    }
    Ok(MasterKey(key))
}
