//! Cipher suites (spec §5): id, name, hash, tag length and raw keystream
//! bytes.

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

/// The hash a suite uses for HKDF and HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteHash {
    Sha256,
    Sha384,
    Sha512,
}

impl SuiteHash {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// Digest length in bytes: the tag length and the MAC key length.
    pub fn bytes(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// The known cipher suites. Ids are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    Aes256Ctr,
    ChaCha20,
    Aes256CtrSha384,
    Aes256CtrSha512,
}

impl CipherSuite {
    pub const ALL: [CipherSuite; 4] = [
        CipherSuite::Aes256Ctr,
        CipherSuite::ChaCha20,
        CipherSuite::Aes256CtrSha384,
        CipherSuite::Aes256CtrSha512,
    ];

    pub fn id(self) -> u8 {
        match self {
            Self::Aes256Ctr => 1,
            Self::ChaCha20 => 2,
            Self::Aes256CtrSha384 => 3,
            Self::Aes256CtrSha512 => 4,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes256Ctr => "aes-256-ctr",
            Self::ChaCha20 => "chacha20",
            Self::Aes256CtrSha384 => "aes-256-ctr-sha384",
            Self::Aes256CtrSha512 => "aes-256-ctr-sha512",
        }
    }

    /// The hash of HKDF and HMAC.
    pub fn hash(self) -> SuiteHash {
        match self {
            Self::Aes256Ctr | Self::ChaCha20 => SuiteHash::Sha256,
            Self::Aes256CtrSha384 => SuiteHash::Sha384,
            Self::Aes256CtrSha512 => SuiteHash::Sha512,
        }
    }

    /// The tag length: the full HMAC output, never truncated.
    pub fn tag_bytes(self) -> usize {
        self.hash().bytes()
    }

    /// The HKDF label of the MAC key (after the KDF prefix).
    pub fn mac_label(self) -> &'static str {
        match self {
            Self::Aes256Ctr | Self::ChaCha20 => "mac",
            Self::Aes256CtrSha384 => "mac/aes-256-ctr-sha384",
            Self::Aes256CtrSha512 => "mac/aes-256-ctr-sha512",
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
            Self::Aes256Ctr | Self::Aes256CtrSha384 | Self::Aes256CtrSha512 => {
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
