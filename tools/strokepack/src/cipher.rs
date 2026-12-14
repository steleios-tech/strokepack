//! Passphrase encryption: PBKDF2 with HMAC-SHA256, -SHA384 or -SHA512 (the
//! pack's hash suite) -> AES-256-GCM, the same construction as the TypeScript
//! `StrokeCipher`. The pack header, version byte included, is passed as
//! associated data, so any change to it makes decryption fail.

use crate::error::PackError;
use crate::hash::HashSuite;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Sha256, Sha384, Sha512};

pub const SALT_BYTES: usize = 16;
pub const IV_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
/// OWASP 2023 guidance for PBKDF2-HMAC-SHA256; used for SHA-384 and SHA-512
/// too (OWASP asks 210,000 for SHA-512, so this is well above it).
pub const DEFAULT_ITERATIONS: u32 = 600_000;
/// A pack may not ask for more than this, so a crafted pack can't hang the server.
pub const MAX_ITERATIONS: u32 = 5_000_000;
pub const MIN_PASSPHRASE_CHARS: usize = 12;
pub const MAX_PASSPHRASE_CHARS: usize = 1024;

/// A 256-bit key that is wiped from memory when dropped.
pub struct Key([u8; 32]);

/// Largest key file read: 64 hex characters plus a line ending, with room.
pub const MAX_KEY_FILE_BYTES: usize = 128;

impl Key {
    /// A fresh random key, for `strokepack keygen`.
    pub fn generate() -> Result<Key, PackError> {
        Ok(Key(random_bytes::<32>()?))
    }

    /// Parses a key file: exactly 64 hex characters, optionally followed by
    /// one line ending. Anything else (short, long, spaces, a passphrase
    /// pasted by mistake, an all-zero key) is refused.
    pub fn from_key_file(text: &[u8]) -> Result<Key, PackError> {
        let bad = || PackError::Passphrase("key file must hold 64 hex characters".into());
        let text = text
            .strip_suffix(b"\n")
            .map(|t| t.strip_suffix(b"\r").unwrap_or(t))
            .unwrap_or(text);
        if text.len() != 64 {
            return Err(bad());
        }
        let mut key = Key([0u8; 32]);
        for (i, pair) in text.chunks(2).enumerate() {
            let hex = |c: u8| (c as char).to_digit(16).ok_or_else(bad);
            key.0[i] = (hex(pair[0])? * 16 + hex(pair[1])?) as u8;
        }
        if key.0.iter().all(|&b| b == 0) {
            return Err(PackError::Passphrase(
                "key file holds an all-zero key".into(),
            ));
        }
        Ok(key)
    }

    /// The raw key, for deriving the A/B slot record's MAC key (HKDF).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key-file text: 64 lowercase hex characters and a newline.
    pub fn to_key_file(&self) -> String {
        let mut s: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        s.push('\n');
        s
    }
}

/// What unlocks an encrypted pack: a passphrase (slow on purpose, so
/// guessing is expensive) or a random key from a key file (nothing to guess,
/// so no slow step).
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    Passphrase(&'a str),
    Key(&'a Key),
}

impl<'a> From<&'a str> for Secret<'a> {
    fn from(p: &'a str) -> Self {
        Secret::Passphrase(p)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // Volatile writes so the compiler can't skip the wipe.
        for b in self.0.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

pub trait KeyDeriver {
    fn derive(
        &self,
        suite: HashSuite,
        passphrase: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Key, PackError>;
}

/// PBKDF2 with HMAC-SHA256, -SHA384 or -SHA512 as its PRF, by suite; a
/// 256-bit key.
pub struct Pbkdf2;

impl KeyDeriver for Pbkdf2 {
    fn derive(
        &self,
        suite: HashSuite,
        passphrase: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Key, PackError> {
        validate_passphrase(passphrase)?;
        if iterations == 0 || iterations > MAX_ITERATIONS {
            return Err(PackError::Format("unsafe iteration count".into()));
        }
        let mut key = Key([0u8; 32]);
        let (pass, out) = (passphrase.as_bytes(), &mut key.0);
        match suite {
            HashSuite::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(pass, salt, iterations, out),
            HashSuite::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(pass, salt, iterations, out),
            HashSuite::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(pass, salt, iterations, out),
        }
        Ok(key)
    }
}

pub trait Sealer {
    fn seal(&self, key: &Key, iv: &[u8], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, PackError>;
    fn open(&self, key: &Key, iv: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, PackError>;
}

pub struct AesGcm;

impl Sealer for AesGcm {
    fn seal(&self, key: &Key, iv: &[u8], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, PackError> {
        let cipher = Aes256Gcm::new_from_slice(&key.0)
            .map_err(|_| PackError::Crypto("bad key length".into()))?;
        let nonce = Nonce::try_from(iv).map_err(|_| PackError::Crypto("bad IV length".into()))?;
        cipher
            .encrypt(&nonce, Payload { msg: plain, aad })
            .map_err(|_| PackError::Crypto("encryption failed".into()))
    }

    fn open(&self, key: &Key, iv: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, PackError> {
        let cipher = Aes256Gcm::new_from_slice(&key.0).map_err(|_| PackError::DecryptFailed)?;
        let nonce = Nonce::try_from(iv).map_err(|_| PackError::DecryptFailed)?;
        cipher
            .decrypt(&nonce, Payload { msg: sealed, aad })
            .map_err(|_| PackError::DecryptFailed)
    }
}

/// Same rules as the web page: 12..=1024 characters, not only whitespace.
pub fn validate_passphrase(passphrase: &str) -> Result<(), PackError> {
    let chars = passphrase.chars().count();
    if !(MIN_PASSPHRASE_CHARS..=MAX_PASSPHRASE_CHARS).contains(&chars) {
        return Err(PackError::Passphrase(format!(
            "must be {MIN_PASSPHRASE_CHARS} to {MAX_PASSPHRASE_CHARS} characters"
        )));
    }
    if passphrase.trim().is_empty() {
        return Err(PackError::Passphrase("must not be only whitespace".into()));
    }
    Ok(())
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], PackError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| PackError::Crypto(format!("no randomness: {e}")))?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct-river-lamp-tiger-moon";

    #[test]
    fn seal_open_round_trip() {
        let key = Pbkdf2
            .derive(HashSuite::Sha256, PASS, b"0123456789abcdef", 1000)
            .unwrap();
        let iv = [7u8; IV_BYTES];
        let sealed = AesGcm.seal(&key, &iv, b"hdr", b"secret").unwrap();
        assert_eq!(sealed.len(), 6 + TAG_BYTES);
        assert_eq!(AesGcm.open(&key, &iv, b"hdr", &sealed).unwrap(), b"secret");
    }

    #[test]
    fn wrong_key_aad_or_tamper_fail_the_same_way() {
        let key = Pbkdf2
            .derive(HashSuite::Sha384, PASS, b"0123456789abcdef", 1000)
            .unwrap();
        let other = Pbkdf2
            .derive(
                HashSuite::Sha384,
                "wrong horse battery",
                b"0123456789abcdef",
                1000,
            )
            .unwrap();
        let iv = [1u8; IV_BYTES];
        let mut sealed = AesGcm.seal(&key, &iv, b"hdr", b"secret").unwrap();
        assert!(matches!(
            AesGcm.open(&other, &iv, b"hdr", &sealed),
            Err(PackError::DecryptFailed)
        ));
        assert!(matches!(
            AesGcm.open(&key, &iv, b"HDR", &sealed),
            Err(PackError::DecryptFailed)
        ));
        sealed[0] ^= 1;
        assert!(matches!(
            AesGcm.open(&key, &iv, b"hdr", &sealed),
            Err(PackError::DecryptFailed)
        ));
    }

    #[test]
    fn passphrase_rules() {
        assert!(validate_passphrase(&"a".repeat(12)).is_ok());
        assert!(validate_passphrase(&"a".repeat(11)).is_err());
        assert!(validate_passphrase(&"a".repeat(1025)).is_err());
        assert!(validate_passphrase(&" ".repeat(20)).is_err());
        // counts characters, not bytes: 12 Hindi letters are fine
        assert!(validate_passphrase(&"भ".repeat(12)).is_ok());
        assert!(validate_passphrase(&"😀".repeat(6)).is_err());
    }

    #[test]
    fn iteration_bounds() {
        for suite in HashSuite::ALL {
            assert!(Pbkdf2.derive(suite, PASS, b"s", 0).is_err());
            assert!(
                Pbkdf2
                    .derive(suite, PASS, b"s", MAX_ITERATIONS + 1)
                    .is_err()
            );
            assert!(Pbkdf2.derive(suite, "short", b"s", 1).is_err());
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// PBKDF2-HMAC-SHA256/384/512 known answers for "passwd"/"salt", one
    /// iteration (the SHA-256 one is RFC 7914 section 11's; all three agree
    /// with OpenSSL `kdf PBKDF2`). The passphrase rules are bypassed: these
    /// test the PRF.
    #[test]
    fn pbkdf2_known_answers() {
        let run = |suite: HashSuite| {
            let mut out = [0u8; 32];
            match suite {
                HashSuite::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(b"passwd", b"salt", 1, &mut out),
                HashSuite::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(b"passwd", b"salt", 1, &mut out),
                HashSuite::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(b"passwd", b"salt", 1, &mut out),
            }
            hex(&out)
        };
        assert_eq!(
            run(HashSuite::Sha256),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        assert_eq!(
            run(HashSuite::Sha384),
            "cd3443723a41cf1460cca9efeede428a8898a82d2ad4d1fc5cca08ed3f4d3cb4"
        );
        assert_eq!(
            run(HashSuite::Sha512),
            "c74319d99499fc3e9013acff597c23c5baf0a0bec5634c46b8352b793e324723"
        );
    }

    #[test]
    fn the_two_suites_derive_different_keys() {
        let a = Pbkdf2
            .derive(HashSuite::Sha256, PASS, b"salt", 1000)
            .unwrap();
        let b = Pbkdf2
            .derive(HashSuite::Sha384, PASS, b"salt", 1000)
            .unwrap();
        let c = Pbkdf2
            .derive(HashSuite::Sha512, PASS, b"salt", 1000)
            .unwrap();
        assert!(a.0 != b.0 && b.0 != c.0 && a.0 != c.0);
        // a SHA-384 key can't open what a SHA-256 key sealed
        let iv = [3u8; IV_BYTES];
        let sealed = AesGcm.seal(&a, &iv, b"h", b"m").unwrap();
        assert!(AesGcm.open(&b, &iv, b"h", &sealed).is_err());
    }

    #[test]
    fn key_file_round_trips() {
        let k = Key::generate().unwrap();
        let text = k.to_key_file();
        assert_eq!(text.len(), 65);
        assert_eq!(Key::from_key_file(text.as_bytes()).unwrap().0, k.0);
        // Windows line ending and no line ending are both fine
        let bare = text.trim_end();
        assert!(Key::from_key_file(bare.as_bytes()).is_ok());
        assert!(Key::from_key_file(format!("{bare}\r\n").as_bytes()).is_ok());
        // upper-case hex is accepted
        assert!(Key::from_key_file(bare.to_uppercase().as_bytes()).is_ok());
        assert_ne!(Key::generate().unwrap().0, k.0);
    }

    #[test]
    fn key_file_rules() {
        let good = "ab".repeat(32);
        assert!(Key::from_key_file(good.as_bytes()).is_ok());
        for bad in [
            String::new(),
            "ab".repeat(31),             // too short
            format!("{good}a"),          // too long
            format!("{good}\n\n"),       // two line endings
            format!(" {}", &good[1..]),  // space
            format!("{}zz", &good[2..]), // not hex
            format!("{}+1", &good[2..]), // sign is not hex
            PASS.to_string(),            // a passphrase by mistake
            "00".repeat(32),             // all-zero key
            format!("{}é", &good[..62]), // non-ASCII
        ] {
            assert!(
                matches!(
                    Key::from_key_file(bad.as_bytes()),
                    Err(PackError::Passphrase(_))
                ),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn randomness_differs() {
        assert_ne!(random_bytes::<16>().unwrap(), random_bytes::<16>().unwrap());
    }
}
