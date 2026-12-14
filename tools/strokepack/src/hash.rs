//! Hash suites: which SHA-2 function a strokepack file uses.
//!
//! Every format (pack, delta, manifest, Merkle root and proof, trust root)
//! names its suite through its version byte, so a reader always knows which
//! function to use and a file can't be read under the wrong one:
//!
//! * **SHA-256**: version 1 (trust root formats 1 and 2), 32-byte hashes,
//!   PBKDF2-HMAC-SHA256 for passphrases. Byte-for-byte what earlier builds
//!   wrote.
//! * **SHA-384**: version 2 (trust root format 3), 48-byte hashes,
//!   PBKDF2-HMAC-SHA384 for passphrases. The CNSA 2.0 hash.
//! * **SHA-512**: version 3 (trust root format 4), 64-byte hashes,
//!   PBKDF2-HMAC-SHA512 for passphrases. Also allowed by CNSA 2.0, and the
//!   one whose collision resistance reaches NIST security category 5
//!   (SHA-384's is category 4; its preimage resistance is far above 5).
//!
//! The version byte is covered by the signature (and, for encrypted packs,
//! by AES-GCM), so it can't be changed to move a file to the other suite.
//! A reader given a minimum suite refuses files below it (fail closed).

use crate::error::PackError;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

/// The longest digest any suite produces (SHA-512).
pub const MAX_HASH_BYTES: usize = 64;

/// Ordered by strength, so `suite >= min` is the policy check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashSuite {
    Sha256,
    /// The base (CNSA 2.0): new packs and roots use it, and it is the weakest
    /// suite accepted unless --min-hash sha256 lowers it for old packs.
    #[default]
    Sha384,
    Sha512,
}

impl HashSuite {
    #[cfg(test)]
    pub const ALL: [HashSuite; 3] = [HashSuite::Sha256, HashSuite::Sha384, HashSuite::Sha512];

    pub fn name(self) -> &'static str {
        match self {
            HashSuite::Sha256 => "sha256",
            HashSuite::Sha384 => "sha384",
            HashSuite::Sha512 => "sha512",
        }
    }

    /// Parses a CLI value: `sha256`, `sha384` or `sha512`, nothing else.
    pub fn parse(text: &str) -> Result<HashSuite, String> {
        match text {
            "sha256" => Ok(HashSuite::Sha256),
            "sha384" => Ok(HashSuite::Sha384),
            "sha512" => Ok(HashSuite::Sha512),
            _ => Err(format!(
                "unknown hash {text:?}: use sha256, sha384 or sha512"
            )),
        }
    }

    /// Digest length in bytes: 32, 48 or 64.
    pub fn bytes(self) -> usize {
        match self {
            HashSuite::Sha256 => 32,
            HashSuite::Sha384 => 48,
            HashSuite::Sha512 => 64,
        }
    }

    /// The version byte of pack, delta, manifest and Merkle files.
    pub fn version(self) -> u8 {
        match self {
            HashSuite::Sha256 => 1,
            HashSuite::Sha384 => 2,
            HashSuite::Sha512 => 3,
        }
    }

    /// The reverse of `version`; unknown versions are refused.
    pub fn of_version(version: u8) -> Option<HashSuite> {
        match version {
            1 => Some(HashSuite::Sha256),
            2 => Some(HashSuite::Sha384),
            3 => Some(HashSuite::Sha512),
            _ => None,
        }
    }

    pub fn digest(self, data: &[u8]) -> Hash {
        match self {
            HashSuite::Sha256 => Hash::from_slice(&Sha256::digest(data)),
            HashSuite::Sha384 => Hash::from_slice(&Sha384::digest(data)),
            HashSuite::Sha512 => Hash::from_slice(&Sha512::digest(data)),
        }
    }

    /// The digest of several parts, as if concatenated.
    pub fn digest_parts(self, parts: &[&[u8]]) -> Hash {
        fn run<D: sha2::Digest>(parts: &[&[u8]]) -> Hash {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            Hash::from_slice(&h.finalize())
        }
        match self {
            HashSuite::Sha256 => run::<Sha256>(parts),
            HashSuite::Sha384 => run::<Sha384>(parts),
            HashSuite::Sha512 => run::<Sha512>(parts),
        }
    }

    /// Refuses `self` if it is below `min`, naming `what`.
    pub fn at_least(self, min: HashSuite, what: &str) -> Result<(), PackError> {
        if self >= min {
            Ok(())
        } else {
            Err(PackError::Format(format!(
                "{what} uses {}, but {} or stronger is required",
                self.name(),
                min.name()
            )))
        }
    }
}

/// A digest of any suite: 32, 48 or 64 bytes, compared by length and value.
/// Ordered by length, then bytes: within one suite, plain byte order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash {
    len: u8,
    bytes: [u8; MAX_HASH_BYTES],
}

impl Hash {
    /// Panics unless `b` is 32, 48 or 64 bytes: callers pass digests or
    /// slices of a length they have already checked.
    pub fn from_slice(b: &[u8]) -> Hash {
        assert!(matches!(b.len(), 32 | 48 | 64), "hash of {} bytes", b.len());
        let mut bytes = [0u8; MAX_HASH_BYTES];
        bytes[..b.len()].copy_from_slice(b);
        Hash {
            len: b.len() as u8,
            bytes,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// The suite this digest belongs to, from its length.
    pub fn suite(&self) -> HashSuite {
        match self.len {
            48 => HashSuite::Sha384,
            64 => HashSuite::Sha512,
            _ => HashSuite::Sha256,
        }
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(h: &Hash) -> String {
        format!("{h:?}")
    }

    /// FIPS 180-4 example values ("abc" and the empty message), as NIST
    /// publishes them; cross-checked with OpenSSL `dgst`.
    #[test]
    fn known_answers() {
        assert_eq!(
            hex(&HashSuite::Sha256.digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&HashSuite::Sha384.digest(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(&HashSuite::Sha384.digest(b"")),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
             274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            hex(&HashSuite::Sha512.digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex(&HashSuite::Sha512.digest(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn parts_equal_the_whole() {
        for s in HashSuite::ALL {
            assert_eq!(s.digest_parts(&[b"ab", b"", b"c"]), s.digest(b"abc"));
        }
    }

    #[test]
    fn versions_round_trip_and_unknown_ones_are_refused() {
        for s in HashSuite::ALL {
            assert_eq!(HashSuite::of_version(s.version()), Some(s));
            assert_eq!(s.digest(b"x").as_bytes().len(), s.bytes());
            assert_eq!(s.digest(b"x").suite(), s);
        }
        for v in [0u8, 4, 255] {
            assert_eq!(HashSuite::of_version(v), None);
        }
    }

    #[test]
    fn names_parse_strictly() {
        for s in HashSuite::ALL {
            assert_eq!(HashSuite::parse(s.name()).unwrap(), s);
        }
        for bad in [
            "", "SHA384", "sha-384", "sha3-512", "sha1", "md5", " sha384",
        ] {
            assert!(HashSuite::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn policy_is_a_minimum() {
        use HashSuite::*;
        assert!(Sha384.at_least(Sha256, "x").is_ok());
        assert!(Sha384.at_least(Sha384, "x").is_ok());
        assert!(Sha256.at_least(Sha256, "x").is_ok());
        assert!(Sha512.at_least(Sha384, "x").is_ok());
        assert!(Sha384.at_least(Sha512, "x").is_err());
        let e = Sha256.at_least(Sha384, "manifest").unwrap_err().to_string();
        assert!(e.contains("manifest uses sha256"), "{e}");
    }

    #[test]
    fn digests_of_different_suites_never_compare_equal() {
        let d: Vec<Hash> = HashSuite::ALL.iter().map(|s| s.digest(b"x")).collect();
        assert!(d[0] != d[1] && d[1] != d[2] && d[0] != d[2]);
        // even when the bytes agree on the shorter length
        assert_ne!(Hash::from_slice(&[0; 32]), Hash::from_slice(&[0; 48]));
        assert_ne!(Hash::from_slice(&[0; 48]), Hash::from_slice(&[0; 64]));
    }

    #[test]
    #[should_panic(expected = "hash of 31 bytes")]
    fn odd_lengths_are_a_bug() {
        Hash::from_slice(&[0; 31]);
    }
}
