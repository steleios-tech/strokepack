//! The surface cipher (spec §5): sub-keys, keystream trits, tag, decrypt.

use crate::error::{Corruption, Result, SfiError};
use crate::key::MasterKey;
use crate::suite::CipherSuite;
use crate::trits::byte_trits;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;

const KDF_LABEL: &str = "lang-sphere/surface-cipher/v2";
const CHUNK: usize = 64 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Sub-keys and keystream for one master key and one suite.
/// `Debug` never prints key bytes.
pub struct SurfaceCipher {
    suite: CipherSuite,
    enc_key: [u8; 32],
    mac_key: [u8; 32],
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
        self.mac_key = [0; 32];
    }
}

fn subkey(key: &MasterKey, label: &str) -> Result<[u8; 32]> {
    let info = format!("{KDF_LABEL}/{label}");
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[]), key.as_bytes())
        .expand(info.as_bytes(), &mut out)
        .map_err(|_| SfiError::InvalidArgument("HKDF output length"))?;
    Ok(out)
}

impl SurfaceCipher {
    pub fn new(key: &MasterKey, suite: CipherSuite) -> Result<Self> {
        Ok(Self {
            suite,
            enc_key: subkey(key, &format!("enc/{}", suite.name()))?,
            mac_key: subkey(key, "mac")?,
        })
    }

    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// The derived encryption sub-key. Secret: exposed for conformance tests.
    pub fn enc_key(&self) -> &[u8; 32] {
        &self.enc_key
    }

    /// The derived MAC sub-key. Secret: exposed for conformance tests.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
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

    /// HMAC-SHA256 tag over `data` with the MAC sub-key.
    pub fn tag(&self, data: &[u8]) -> Result<[u8; 32]> {
        let mut mac = self.mac()?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    /// Constant-time tag check.
    pub fn verify(&self, data: &[u8], tag: &[u8]) -> Result<()> {
        let mut mac = self.mac()?;
        mac.update(data);
        mac.verify_slice(tag)
            .map_err(|_| SfiError::Damaged(Corruption::Tag))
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

    fn mac(&self) -> Result<HmacSha256> {
        HmacSha256::new_from_slice(&self.mac_key)
            .map_err(|_| SfiError::InvalidArgument("HMAC key length"))
    }
}
