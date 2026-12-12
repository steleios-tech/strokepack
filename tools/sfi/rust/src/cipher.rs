//! The surface cipher (spec §5): sub-keys, keystream trits, tag, decrypt.

use crate::error::{Corruption, Result, SfiError};
use crate::key::MasterKey;
use crate::suite::{CipherSuite, SuiteHash};
use crate::trits::byte_trits;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};
use std::fmt;

const KDF_LABEL: &str = "lang-sphere/surface-cipher/v2";
const CHUNK: usize = 64 * 1024;
/// The longest MAC key and tag of any suite (HMAC-SHA512).
pub const MAX_TAG_BYTES: usize = 64;

/// Sub-keys and keystream for one master key and one suite.
/// `Debug` never prints key bytes.
pub struct SurfaceCipher {
    suite: CipherSuite,
    enc_key: [u8; 32],
    mac_key: [u8; MAX_TAG_BYTES], // the first `suite.tag_bytes()` are used
}

impl fmt::Debug for SurfaceCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurfaceCipher")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Drop for SurfaceCipher {
    fn drop(&mut self) {
        // Best effort without `unsafe`/extra crates: the compiler may elide it.
        self.enc_key = [0; 32];
        self.mac_key = [0; MAX_TAG_BYTES];
    }
}

/// HKDF (empty salt) of the master key with `hash`, into all of `out`.
fn subkey(key: &MasterKey, hash: SuiteHash, label: &str, out: &mut [u8]) -> Result<()> {
    let info = format!("{KDF_LABEL}/{label}");
    let salt: Option<&[u8]> = Some(&[]);
    let done = match hash {
        SuiteHash::Sha256 => Hkdf::<Sha256>::new(salt, key.as_bytes()).expand(info.as_bytes(), out),
        SuiteHash::Sha384 => Hkdf::<Sha384>::new(salt, key.as_bytes()).expand(info.as_bytes(), out),
        SuiteHash::Sha512 => Hkdf::<Sha512>::new(salt, key.as_bytes()).expand(info.as_bytes(), out),
    };
    done.map_err(|_| SfiError::InvalidArgument("HKDF output length"))
}

/// HMAC with one of the suite hashes.
enum AnyHmac {
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
}

impl AnyHmac {
    fn new(hash: SuiteHash, key: &[u8]) -> Result<Self> {
        let bad = |_| SfiError::InvalidArgument("HMAC key length");
        Ok(match hash {
            SuiteHash::Sha256 => Self::Sha256(Hmac::new_from_slice(key).map_err(bad)?),
            SuiteHash::Sha384 => Self::Sha384(Hmac::new_from_slice(key).map_err(bad)?),
            SuiteHash::Sha512 => Self::Sha512(Hmac::new_from_slice(key).map_err(bad)?),
        })
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(m) => m.update(data),
            Self::Sha384(m) => m.update(data),
            Self::Sha512(m) => m.update(data),
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(m) => m.finalize().into_bytes().to_vec(),
            Self::Sha384(m) => m.finalize().into_bytes().to_vec(),
            Self::Sha512(m) => m.finalize().into_bytes().to_vec(),
        }
    }

    /// Constant-time comparison of the full tag (a shorter `tag` fails).
    fn verify(self, tag: &[u8]) -> bool {
        match self {
            Self::Sha256(m) => m.verify_slice(tag).is_ok(),
            Self::Sha384(m) => m.verify_slice(tag).is_ok(),
            Self::Sha512(m) => m.verify_slice(tag).is_ok(),
        }
    }
}

impl SurfaceCipher {
    pub fn new(key: &MasterKey, suite: CipherSuite) -> Result<Self> {
        let mut c = Self {
            suite,
            enc_key: [0; 32],
            mac_key: [0; MAX_TAG_BYTES],
        };
        let hash = suite.hash();
        subkey(key, hash, &format!("enc/{}", suite.name()), &mut c.enc_key)?;
        let mac = c
            .mac_key
            .get_mut(..suite.tag_bytes())
            .ok_or(SfiError::InvalidArgument("HMAC key length"))?;
        subkey(key, hash, suite.mac_label(), mac)?;
        Ok(c)
    }

    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// The derived encryption sub-key. Secret: exposed for conformance tests.
    pub fn enc_key(&self) -> &[u8; 32] {
        &self.enc_key
    }

    /// The derived MAC sub-key (`suite.tag_bytes()` long). Secret: exposed
    /// for conformance tests.
    pub fn mac_key(&self) -> &[u8] {
        self.mac_key
            .get(..self.suite.tag_bytes())
            .unwrap_or(&self.mac_key)
    }

    /// The first `count` keystream trits: bytes ≥ 243 skipped, 5 trits each.
    pub fn keystream(&self, nonce: &[u8; 12], count: usize) -> Result<Vec<u8>> {
        let mut source = self.suite.keystream(&self.enc_key, nonce);
        let mut out = Vec::with_capacity(count.saturating_add(4));
        let mut buf = vec![0u8; CHUNK];
        while out.len() < count {
            source.fill(&mut buf)?;
            for &b in &buf {
                if b >= 243 {
                    continue; // rejection sampling keeps every trit uniform
                }
                out.extend_from_slice(&byte_trits(b));
                if out.len() >= count {
                    break;
                }
            }
        }
        out.truncate(count);
        Ok(out)
    }

    /// HMAC tag over `data` with the MAC sub-key and the suite's hash
    /// (`suite.tag_bytes()` long).
    pub fn tag(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut mac = self.mac()?;
        mac.update(data);
        Ok(mac.finalize())
    }

    /// Constant-time tag check; the tag must be the suite's full length.
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<()> {
        let mut mac = self.mac()?;
        mac.update(data);
        if tag.len() == self.suite.tag_bytes() && mac.verify(tag) {
            Ok(())
        } else {
            Err(SfiError::Damaged(Corruption::Tag))
        }
    }

    /// `p[i] = (c[i] − k[i]) mod 3`, in place.
    pub fn decrypt(&self, trits: &mut [u8], nonce: &[u8; 12]) -> Result<()> {
        if trits.iter().any(|&t| t > 2) {
            return Err(SfiError::InvalidArgument("trit must be 0, 1 or 2"));
        }
        let k = self.keystream(nonce, trits.len())?;
        for (c, x) in trits.iter_mut().zip(k) {
            *c = (*c + 3 - x) % 3;
        }
        Ok(())
    }

    fn mac(&self) -> Result<AnyHmac> {
        AnyHmac::new(self.suite.hash(), self.mac_key())
    }
}
