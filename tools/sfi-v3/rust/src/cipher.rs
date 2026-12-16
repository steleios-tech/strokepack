//! Sub-keys, the keystream of secret strokes, and the tag.

use crate::error::{Result, SfiError};
use crate::file::NONCE_BYTES;
use crate::key::MasterKey;
use crate::suite::Suite;
use crate::trits::{byte_trits, BYTE_STATES};
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha384, Sha512};
use std::fmt;

const KDF_LABEL: &str = "strokepack/index/v3";
const CHUNK: usize = 64 * 1024;
const MAX_TAG_BYTES: usize = 64;

/// The two sub-keys of one master key and one suite.
pub struct IndexCipher {
    suite: Suite,
    enc_key: [u8; 32],
    mac_key: [u8; MAX_TAG_BYTES], // the first `suite.tag_bytes()` are used
}

impl fmt::Debug for IndexCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexCipher")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Drop for IndexCipher {
    fn drop(&mut self) {
        // Best effort without `unsafe`/extra crates: the compiler may elide it.
        self.enc_key = [0; 32];
        self.mac_key = [0; MAX_TAG_BYTES];
    }
}

fn subkey(key: &MasterKey, suite: Suite, purpose: &str, out: &mut [u8]) -> Result<()> {
    let info = format!("{KDF_LABEL}/{purpose}/{}", suite.name());
    let salt: Option<&[u8]> = Some(&[]);
    match suite {
        Suite::Sha384 => Hkdf::<Sha384>::new(salt, key.as_bytes()).expand(info.as_bytes(), out),
        Suite::Sha512 => Hkdf::<Sha512>::new(salt, key.as_bytes()).expand(info.as_bytes(), out),
    }
    .map_err(|_| SfiError::InvalidArgument("HKDF output length"))
}

/// HMAC with the suite's hash.
enum SuiteMac {
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
}

impl IndexCipher {
    pub fn new(key: &MasterKey, suite: Suite) -> Result<Self> {
        let mut c = Self {
            suite,
            enc_key: [0; 32],
            mac_key: [0; MAX_TAG_BYTES],
        };
        subkey(key, suite, "enc", &mut c.enc_key)?;
        let mac_key = c
            .mac_key
            .get_mut(..suite.tag_bytes())
            .ok_or(SfiError::InvalidArgument("HMAC key length"))?;
        subkey(key, suite, "mac", mac_key)?;
        Ok(c)
    }

    fn mac(&self, data: &[u8]) -> Result<SuiteMac> {
        let bad = || SfiError::InvalidArgument("HMAC key length");
        let key = self.mac_key.get(..self.suite.tag_bytes()).ok_or_else(bad)?;
        Ok(match self.suite {
            Suite::Sha384 => SuiteMac::Sha384(
                Hmac::new_from_slice(key)
                    .map_err(|_| bad())?
                    .chain_update(data),
            ),
            Suite::Sha512 => SuiteMac::Sha512(
                Hmac::new_from_slice(key)
                    .map_err(|_| bad())?
                    .chain_update(data),
            ),
        })
    }

    /// The tag a writer appends. A reader only uses [`Self::verify`].
    pub fn tag(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(match self.mac(data)? {
            SuiteMac::Sha384(m) => m.finalize().into_bytes().to_vec(),
            SuiteMac::Sha512(m) => m.finalize().into_bytes().to_vec(),
        })
    }

    /// Checks a full-length tag in constant time.
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<()> {
        match self.mac(data)? {
            SuiteMac::Sha384(m) => m.verify_slice(tag),
            SuiteMac::Sha512(m) => m.verify_slice(tag),
        }
        .map_err(|_| SfiError::WrongKeyOrDamaged)
    }

    /// `p = (c - k) mod 3`, in place. Call it only after [`Self::verify`].
    pub fn decrypt(&self, trits: &mut [u8], nonce: &[u8; NONCE_BYTES]) -> Result<()> {
        self.combine(trits, nonce, |c, k| (c + 3 - k) % 3)
    }

    /// `c = (p + k) mod 3`, in place. For tests and writers: a nonce must
    /// never be used twice with one key.
    pub fn encrypt(&self, trits: &mut [u8], nonce: &[u8; NONCE_BYTES]) -> Result<()> {
        self.combine(trits, nonce, |p, k| (p + k) % 3)
    }

    fn combine(
        &self,
        trits: &mut [u8],
        nonce: &[u8; NONCE_BYTES],
        op: impl Fn(u8, u8) -> u8,
    ) -> Result<()> {
        if trits.iter().any(|&t| t > 2) {
            return Err(SfiError::InvalidArgument("trit must be 0, 1 or 2"));
        }
        let mut block = [0u8; 16]; // the last 4 bytes count from 0
        for (b, n) in block.iter_mut().zip(nonce) {
            *b = *n;
        }
        let mut aes = Ctr128BE::<Aes256>::new(&self.enc_key.into(), &block.into());
        let mut buf = vec![0u8; CHUNK];
        let mut groups = trits.chunks_mut(5);
        loop {
            buf.fill(0);
            aes.try_apply_keystream(&mut buf)
                .map_err(|_| SfiError::InvalidArgument("stroke stream too long"))?;
            // Skipping bytes of 243 and above keeps every stroke uniform.
            for &b in buf.iter().filter(|&&b| b < BYTE_STATES) {
                let Some(group) = groups.next() else {
                    return Ok(());
                };
                for (t, k) in group.iter_mut().zip(byte_trits(b)) {
                    *t = op(*t, k);
                }
            }
        }
    }
}
