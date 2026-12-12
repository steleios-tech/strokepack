//! Cipher suites (spec §5): id, name and raw keystream bytes.

use crate::error::{Corruption, Result, SfiError};
use aes::Aes256;
use chacha20::ChaCha20;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

/// A source of raw keystream bytes (the encryption of zero bytes).
pub trait KeystreamSource {
    /// Overwrites `buf` with the next `buf.len()` keystream bytes.
    fn fill(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// AES-256-CTR, counter block `nonce ‖ 00000000`, incremented big-endian.
struct AesCtrStream(Ctr128BE<Aes256>);

/// ChaCha20 per RFC 8439 (96-bit nonce), block counter starting at 0.
struct ChaChaStream(ChaCha20);

fn apply<S: StreamCipher>(cipher: &mut S, buf: &mut [u8]) -> Result<()> {
    buf.fill(0);
    cipher
        .try_apply_keystream(buf)
        .map_err(|_| SfiError::Damaged(Corruption::KeystreamExhausted))
}

impl KeystreamSource for AesCtrStream {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        apply(&mut self.0, buf)
    }
}

impl KeystreamSource for ChaChaStream {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        apply(&mut self.0, buf)
    }
}

/// The known cipher suites. Ids are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    Aes256Ctr,
    ChaCha20,
}

impl CipherSuite {
    pub const ALL: [CipherSuite; 2] = [CipherSuite::Aes256Ctr, CipherSuite::ChaCha20];

    pub fn id(self) -> u8 {
        match self {
            Self::Aes256Ctr => 1,
            Self::ChaCha20 => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes256Ctr => "aes-256-ctr",
            Self::ChaCha20 => "chacha20",
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }

    pub fn from_name(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .ok_or(SfiError::UnknownSuiteName)
    }

    /// The raw keystream for an encryption key and a 12-byte nonce.
    pub fn keystream(self, enc_key: &[u8; 32], nonce: &[u8; 12]) -> Box<dyn KeystreamSource> {
        match self {
            Self::Aes256Ctr => {
                let mut iv = [0u8; 16];
                iv[..12].copy_from_slice(nonce);
                Box::new(AesCtrStream(Ctr128BE::<Aes256>::new(
                    enc_key.into(),
                    (&iv).into(),
                )))
            }
            Self::ChaCha20 => Box::new(ChaChaStream(ChaCha20::new(enc_key.into(), nonce.into()))),
        }
    }
}
