//! The pack format and the pack/unpack pipeline.
//!
//! bytes = "SPK" | version | flags | [release u64 BE] | [encryption header] | payload
//! version: the hash suite (see `hash`): 1 = SHA-256, 2 = SHA-384,
//! 3 = SHA-512. It selects the passphrase key derivation (PBKDF2-HMAC with
//! that hash) and the hash of a delta payload, and it is authenticated like
//! the rest of the header, so it can't be changed to weaken either.
//! encryption header, passphrase: iterations u32 BE | salt 16 | iv 12
//! encryption header, key file:   iv 12   (random key, so no slow derivation)
//! flags: bit 0 = compressed, bit 1 = encrypted, bit 2 = delta (the payload
//! is a `delta` against a base pack, applied after decompression), bit 3 =
//! keyed (encrypted with a key file, not a passphrase), bit 4 = released (a
//! release number follows the flags; it is part of the authenticated header,
//! so it can't be edited, and lets a runner refuse older packs), bit 5 =
//! signed, bit 6 = hybrid signature, bit 7 = the ML-DSA part is ML-DSA-87
//! (see `SIGNED`, `HYBRID`, `ML_DSA_87`; bits 5 and 7 without bit 6 = pure
//! ML-DSA-87, no Ed25519 part). Version-1 packs without bits 2-7
//! are byte-for-byte what earlier builds wrote. When encrypted, everything
//! before the payload is authenticated (AES-GCM associated data).
//! The whole thing is then written as strokes, 6 per byte.

use crate::cipher::{
    DEFAULT_ITERATIONS, IV_BYTES, KeyDeriver, MAX_ITERATIONS, SALT_BYTES, Sealer, Secret,
    random_bytes,
};
use crate::compress::Compressor;
use crate::delta;
use crate::error::PackError;
use crate::hash::HashSuite;
use crate::signing::{Scheme, SignKey, VerifyKey};
use crate::strokes::{STROKES_PER_BYTE, StrokeCodec};
use std::time::{Duration, Instant};

const MAGIC: &[u8; 3] = b"SPK";
const COMPRESSED: u8 = 0b01;
const ENCRYPTED: u8 = 0b10;
const DELTA: u8 = 0b100;
const KEYED: u8 = 0b1000;
const RELEASED: u8 = 0b1_0000;
/// A signature follows the payload and covers every byte before it: header
/// (flags included), release, encryption header and ciphertext.
const SIGNED: u8 = 0b10_0000;
/// With SIGNED: the signature is hybrid, Ed25519 (64 bytes) then ML-DSA-65
/// (3309 bytes); without it, Ed25519 only. The flag is itself signed, so it
/// cannot be cleared to strip the post-quantum half.
const HYBRID: u8 = 0b100_0000;
/// With HYBRID: the ML-DSA half is ML-DSA-87 (4627 bytes), not ML-DSA-65.
/// With SIGNED but without HYBRID: the signature is ML-DSA-87 alone (4627
/// bytes, no Ed25519 part). Builds that predate either refuse such packs.
const ML_DSA_87: u8 = 0b1000_0000;
const KNOWN_FLAGS: u8 =
    COMPRESSED | ENCRYPTED | DELTA | KEYED | RELEASED | SIGNED | HYBRID | ML_DSA_87;
const _: () = assert!(
    KNOWN_FLAGS == 0xff,
    "a new flag needs an unknown-flags check"
);
const SCHEME_FLAGS: u8 = SIGNED | HYBRID | ML_DSA_87;

/// The signature flags for `scheme` (`None`: unsigned).
fn scheme_flags(scheme: Option<Scheme>) -> u8 {
    match scheme {
        None => 0,
        Some(Scheme::Ed25519) => SIGNED,
        Some(Scheme::Hybrid) => SIGNED | HYBRID,
        Some(Scheme::Hybrid87) => SIGNED | HYBRID | ML_DSA_87,
        Some(Scheme::MlDsa87) => SIGNED | ML_DSA_87,
    }
}

/// The reverse of `scheme_flags`: exactly the five combinations it writes
/// are accepted, so every signed pack names one scheme (modelled in
/// `formal/Formal/Schemes.lean`, `packScheme`).
fn scheme_of_flags(flags: u8) -> Result<Option<Scheme>, PackError> {
    match flags & SCHEME_FLAGS {
        0 => Ok(None),
        SIGNED => Ok(Some(Scheme::Ed25519)),
        f if f == SIGNED | HYBRID => Ok(Some(Scheme::Hybrid)),
        f if f == SIGNED | HYBRID | ML_DSA_87 => Ok(Some(Scheme::Hybrid87)),
        f if f == SIGNED | ML_DSA_87 => Ok(Some(Scheme::MlDsa87)),
        _ => Err(PackError::Format(
            "signature flags without the signed flag".into(),
        )),
    }
}

/// Which secret a pack needs to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    Nothing,
    Passphrase,
    KeyFile,
}
/// Largest original file we pack or restore: 64 MiB.
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Largest pack (bytes, before strokes): the file + worst-case gzip overhead
/// (stored blocks add 5 bytes per 64 KiB) + header + tag.
pub const MAX_PACK_BYTES: usize = MAX_FILE_BYTES + MAX_FILE_BYTES / 1000 + 1024;
/// Largest stroke file read: 7 characters per byte plus room for re-wrapping.
pub const MAX_STROKE_FILE_BYTES: usize = MAX_PACK_BYTES * (STROKES_PER_BYTE + 2);

#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub compress: bool,
    pub encrypt: bool,
    /// Release number written into the header; 0 = none.
    pub release: u64,
}

/// Wall-clock time per stage, for the report.
#[derive(Debug, Default)]
pub struct Timings {
    pub delta: Duration,
    pub compress: Duration,
    pub key: Duration,
    pub cipher: Duration,
    pub strokes: Duration,
    /// Signature (or manifest) verification.
    pub verify: Duration,
}

impl Timings {
    pub fn total(&self) -> Duration {
        self.delta + self.compress + self.key + self.cipher + self.strokes + self.verify
    }
}

/// Composes the stages; each is a trait, so tests can swap any of them.
pub struct Packer<'a> {
    pub codec: &'a dyn StrokeCodec,
    pub compressor: &'a dyn Compressor,
    pub deriver: &'a dyn KeyDeriver,
    pub sealer: &'a dyn Sealer,
    pub iterations: u32,
    pub min_iterations: u32,
    /// Signs every pack made (build server only).
    pub signer: Option<&'a SignKey>,
    /// When set, only packs signed by this key are unpacked (devices).
    pub verifier: Option<&'a VerifyKey>,
    /// The hash suite of packs made (their version byte).
    pub suite: HashSuite,
    /// Packs of a weaker suite are refused on unpack.
    pub min_suite: HashSuite,
}

impl Packer<'_> {
    pub fn pack(
        &self,
        data: &[u8],
        opts: Options,
        secret: Option<Secret<'_>>,
    ) -> Result<(Vec<u8>, Timings), PackError> {
        self.pack_with_base(data, None, opts, secret)
    }

    /// Like `pack`; with a base, stores only the difference from it.
    pub fn pack_with_base(
        &self,
        data: &[u8],
        base: Option<&[u8]>,
        opts: Options,
        secret: Option<Secret<'_>>,
    ) -> Result<(Vec<u8>, Timings), PackError> {
        if data.len() > MAX_FILE_BYTES || base.is_some_and(|b| b.len() > MAX_FILE_BYTES) {
            return Err(PackError::TooLarge(MAX_FILE_BYTES));
        }
        let mut t = Timings::default();
        let mut flags = 0u8;

        let start = Instant::now();
        let diffed;
        let data = match base {
            Some(b) => {
                flags |= DELTA;
                diffed = delta::diff(self.suite, b, data);
                if diffed.len() > MAX_FILE_BYTES {
                    return Err(PackError::TooLarge(MAX_FILE_BYTES));
                }
                diffed.as_slice()
            }
            None => data,
        };
        t.delta = start.elapsed();

        let start = Instant::now();
        let body = if opts.compress {
            flags |= COMPRESSED;
            self.compressor.compress(data)?
        } else {
            data.to_vec()
        };
        t.compress = start.elapsed();

        if opts.release > 0 {
            flags |= RELEASED;
        }
        // Set before the header is written, so the flag is inside the
        // encrypted header's authentication too.
        flags |= scheme_flags(self.signer.map(SignKey::scheme));
        let push_flags = |header: &mut Vec<u8>, flags: u8| {
            header.push(flags);
            if opts.release > 0 {
                header.extend_from_slice(&opts.release.to_be_bytes());
            }
        };
        let mut header = vec![MAGIC[0], MAGIC[1], MAGIC[2], self.suite.version()];
        let payload = if opts.encrypt {
            flags |= ENCRYPTED;
            let secret = secret.ok_or_else(|| PackError::Passphrase("required".into()))?;
            let iv = random_bytes::<IV_BYTES>()?;
            let derived;
            let key = match secret {
                Secret::Passphrase(pass) => {
                    let salt = random_bytes::<SALT_BYTES>()?;
                    push_flags(&mut header, flags);
                    header.extend_from_slice(&self.iterations.to_be_bytes());
                    header.extend_from_slice(&salt);
                    let start = Instant::now();
                    derived = self
                        .deriver
                        .derive(self.suite, pass, &salt, self.iterations)?;
                    t.key = start.elapsed();
                    &derived
                }
                Secret::Key(key) => {
                    push_flags(&mut header, flags | KEYED);
                    key
                }
            };
            header.extend_from_slice(&iv);
            let start = Instant::now();
            let sealed = self.sealer.seal(key, &iv, &header, &body)?;
            t.cipher = start.elapsed();
            sealed
        } else {
            push_flags(&mut header, flags);
            body
        };

        let mut bytes = header;
        bytes.extend_from_slice(&payload);
        if let Some(signer) = self.signer {
            let signature = signer.sign(&bytes)?;
            bytes.extend_from_slice(&signature);
        }
        let start = Instant::now();
        let strokes = self.codec.encode(&bytes);
        t.strokes = start.elapsed();
        Ok((strokes, t))
    }

    pub fn unpack(
        &self,
        strokes: &[u8],
        secret: Option<Secret<'_>>,
    ) -> Result<(Vec<u8>, Timings), PackError> {
        self.unpack_with_base(strokes, None, secret)
    }

    pub fn unpack_with_base(
        &self,
        strokes: &[u8],
        base: Option<&[u8]>,
        secret: Option<Secret<'_>>,
    ) -> Result<(Vec<u8>, Timings), PackError> {
        if strokes.len() > MAX_STROKE_FILE_BYTES {
            return Err(PackError::TooLarge(MAX_STROKE_FILE_BYTES));
        }
        let start = Instant::now();
        let bytes = self.codec.decode(strokes, MAX_PACK_BYTES)?;
        let decoded = start.elapsed();
        let (data, mut t) = self.unpack_bytes_with_base(&bytes, base, secret)?;
        t.strokes = decoded;
        Ok((data, t))
    }

    /// The second half of unpack, for callers that already decoded the
    /// strokes (e.g. streamed from a file with `StrokeDecoder`). The CLI
    /// uses the `_with_base` form; this one stays for tests.
    #[cfg(test)]
    pub fn unpack_bytes(
        &self,
        bytes: &[u8],
        secret: Option<Secret<'_>>,
    ) -> Result<(Vec<u8>, Timings), PackError> {
        self.unpack_bytes_with_base(bytes, None, secret)
    }

    /// Which secret these (decoded) pack bytes need. Unreadable headers say
    /// `Nothing`; unpacking then reports the real problem.
    pub fn needs(bytes: &[u8]) -> Needs {
        if bytes.len() < 5 || &bytes[..3] != MAGIC || bytes[4] & ENCRYPTED == 0 {
            Needs::Nothing
        } else if bytes[4] & KEYED != 0 {
            Needs::KeyFile
        } else {
            Needs::Passphrase
        }
    }

    /// The release number in a pack's header (0 if it has none). Only
    /// trustworthy after the pack has been unpacked successfully, which
    /// authenticates the header.
    pub fn release_of(bytes: &[u8]) -> u64 {
        if bytes.len() >= 13 && &bytes[..3] == MAGIC && bytes[4] & RELEASED != 0 {
            u64::from_be_bytes(bytes[5..13].try_into().expect("8 bytes"))
        } else {
            0
        }
    }

    /// Whether these bytes start like a pack ("SPK", a known version, flags).
    #[cfg(test)]
    pub fn is_pack(bytes: &[u8]) -> bool {
        Self::suite_of(bytes).is_some()
    }

    /// The hash suite these pack bytes name. Only trustworthy after the pack
    /// has been unpacked successfully, which authenticates the header.
    pub fn suite_of(bytes: &[u8]) -> Option<HashSuite> {
        if bytes.len() >= 5 && &bytes[..3] == MAGIC {
            HashSuite::of_version(bytes[3])
        } else {
            None
        }
    }

    /// Whether these pack bytes carry a signature.
    pub fn is_signed(bytes: &[u8]) -> bool {
        Self::signature_scheme(bytes).is_some()
    }

    /// Which signature these pack bytes carry, if any. Only trustworthy
    /// after the pack has been unpacked with a verify key.
    pub fn signature_scheme(bytes: &[u8]) -> Option<Scheme> {
        if bytes.len() < 5 || &bytes[..3] != MAGIC {
            None
        } else {
            scheme_of_flags(bytes[4]).ok().flatten()
        }
    }

    /// Whether these pack bytes are a delta (need a base to unpack).
    pub fn is_delta(bytes: &[u8]) -> bool {
        bytes.len() >= 5 && &bytes[..3] == MAGIC && bytes[4] & DELTA != 0
    }

    pub fn unpack_bytes_with_base(
        &self,
        bytes: &[u8],
        base: Option<&[u8]>,
        secret: Option<Secret<'_>>,
    ) -> Result<(Vec<u8>, Timings), PackError> {
        let mut t = Timings::default();
        if bytes.len() > MAX_PACK_BYTES {
            return Err(PackError::TooLarge(MAX_PACK_BYTES));
        }

        if bytes.len() < 5 || &bytes[..3] != MAGIC {
            return Err(PackError::Format("missing SPK header".into()));
        }
        let suite = HashSuite::of_version(bytes[3])
            .ok_or_else(|| PackError::Format(format!("unknown version {}", bytes[3])))?;
        // Before any other work: a pack below the required suite is refused.
        suite.at_least(self.min_suite, "pack")?;
        let flags = bytes[4];
        // Every bit of the flags byte has a meaning (KNOWN_FLAGS is 0xff);
        // combinations that mean nothing are refused where they are read.

        let at = if flags & RELEASED != 0 { 13 } else { 5 };
        if bytes.len() < at {
            return Err(PackError::Format("truncated release number".into()));
        }
        if flags & RELEASED != 0 && Self::release_of(bytes) == 0 {
            return Err(PackError::Format("release number 0 is reserved".into()));
        }
        if flags & KEYED != 0 && flags & ENCRYPTED == 0 {
            return Err(PackError::Format("keyed but not encrypted".into()));
        }
        let scheme = scheme_of_flags(flags)?;
        // Signature first, before any decryption work: a pack not signed by
        // the trusted key is refused without touching its contents.
        let bytes = if let Some(scheme) = scheme {
            let sig_bytes = scheme.signature_bytes();
            if bytes.len() < at + sig_bytes {
                return Err(PackError::Signature("truncated signature".into()));
            }
            let (message, signature) = bytes.split_at(bytes.len() - sig_bytes);
            if let Some(verifier) = self.verifier {
                let start = Instant::now();
                verifier.verify(message, signature, scheme)?;
                t.verify = start.elapsed();
            }
            message
        } else {
            if self.verifier.is_some() {
                return Err(PackError::Signature(
                    "pack is not signed, but a verify key is set".into(),
                ));
            }
            bytes
        };
        let body = if flags & ENCRYPTED != 0 {
            let keyed = flags & KEYED != 0;
            let header_len = if keyed {
                at + IV_BYTES
            } else {
                at + 4 + SALT_BYTES + IV_BYTES
            };
            if bytes.len() < header_len + crate::cipher::TAG_BYTES {
                return Err(PackError::Format("too short to be encrypted".into()));
            }
            let (header, sealed) = bytes.split_at(header_len);
            let iv = &header[header_len - IV_BYTES..];
            let derived;
            let key = match (keyed, secret) {
                (_, None) => return Err(PackError::Passphrase("required".into())),
                (true, Some(Secret::Key(key))) => key,
                (true, Some(Secret::Passphrase(_))) => {
                    return Err(PackError::Passphrase(
                        "this pack was made with a key file: give --key-file".into(),
                    ));
                }
                (false, Some(Secret::Key(_))) => {
                    return Err(PackError::Passphrase(
                        "this pack was made with a passphrase, not a key file".into(),
                    ));
                }
                (false, Some(Secret::Passphrase(pass))) => {
                    let iterations =
                        u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
                    if iterations < self.min_iterations || iterations > MAX_ITERATIONS {
                        return Err(PackError::Format("unsafe iteration count".into()));
                    }
                    let salt = &header[at + 4..at + 4 + SALT_BYTES];
                    let start = Instant::now();
                    derived = self.deriver.derive(suite, pass, salt, iterations)?;
                    t.key = start.elapsed();
                    &derived
                }
            };
            let start = Instant::now();
            let plain = self.sealer.open(key, iv, header, sealed)?;
            t.cipher = start.elapsed();
            plain
        } else {
            bytes[at..].to_vec()
        };

        let start = Instant::now();
        let data = if flags & COMPRESSED != 0 {
            self.compressor.decompress(&body, MAX_FILE_BYTES)?
        } else {
            if body.len() > MAX_FILE_BYTES {
                return Err(PackError::TooLarge(MAX_FILE_BYTES));
            }
            body
        };
        t.compress = start.elapsed();

        if flags & DELTA == 0 {
            if base.is_some() {
                return Err(PackError::WrongBase(
                    "--base given but this is a full pack".into(),
                ));
            }
            return Ok((data, t));
        }
        let base = base.ok_or_else(|| {
            PackError::WrongBase("this is a delta pack: give its base with --base".into())
        })?;
        let start = Instant::now();
        let data = delta::apply(suite, base, &data, MAX_FILE_BYTES)?;
        t.delta = start.elapsed();
        Ok((data, t))
    }
}

pub fn default_iterations() -> u32 {
    DEFAULT_ITERATIONS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::{AesGcm, Key, Pbkdf2};
    use crate::compress::Gzip;
    use crate::strokes::ByteStrokes;

    const PASS: &str = "correct-river-lamp-tiger-moon";

    fn packer<'a>(gz: &'a Gzip) -> Packer<'a> {
        Packer {
            codec: &ByteStrokes,
            compressor: gz,
            deriver: &Pbkdf2,
            sealer: &AesGcm,
            iterations: 1000,
            min_iterations: 1000,
            signer: None,
            verifier: None,
            suite: HashSuite::Sha256,
            min_suite: HashSuite::Sha256,
        }
    }

    fn all_options() -> [Options; 4] {
        [
            Options {
                compress: false,
                encrypt: false,
                release: 0,
            },
            Options {
                compress: true,
                encrypt: false,
                release: 0,
            },
            Options {
                compress: false,
                encrypt: true,
                release: 0,
            },
            Options {
                compress: true,
                encrypt: true,
                release: 0,
            },
        ]
    }

    #[test]
    fn every_option_round_trips_exact_bytes() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let data: Vec<u8> = b"fn main() {\n\tprintln!(\"hi \xE0\xA4\xAD\");\n}\n\x00\xFF".to_vec();
        for opts in all_options() {
            let (strokes, _) = p.pack(&data, opts, Some(PASS.into())).unwrap();
            assert!(strokes.iter().all(|b| b"\\|/ ".contains(b)));
            let (back, _) = p.unpack(&strokes, Some(PASS.into())).unwrap();
            assert_eq!(back, data, "{opts:?}");
        }
    }

    #[test]
    fn empty_file_round_trips() {
        let gz = Gzip::default();
        let p = packer(&gz);
        for opts in all_options() {
            let (s, _) = p.pack(b"", opts, Some(PASS.into())).unwrap();
            assert!(p.unpack(&s, Some(PASS.into())).unwrap().0.is_empty());
        }
    }

    #[test]
    fn compression_shrinks_code() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let code = include_bytes!("pack.rs");
        let plain = p
            .pack(
                code,
                Options {
                    compress: false,
                    encrypt: true,
                    release: 0,
                },
                Some(PASS.into()),
            )
            .unwrap()
            .0;
        let packed = p
            .pack(
                code,
                Options {
                    compress: true,
                    encrypt: true,
                    release: 0,
                },
                Some(PASS.into()),
            )
            .unwrap()
            .0;
        assert!(packed.len() * 2 < plain.len());
    }

    #[test]
    fn encrypted_packs_differ_each_time() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let o = Options {
            compress: true,
            encrypt: true,
            release: 0,
        };
        assert_ne!(
            p.pack(b"same", o, Some(PASS.into())).unwrap().0,
            p.pack(b"same", o, Some(PASS.into())).unwrap().0
        );
    }

    #[test]
    fn wrong_passphrase_and_tampering_fail() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let (s, _) = p
            .pack(
                b"secret",
                Options {
                    compress: true,
                    encrypt: true,
                    release: 0,
                },
                Some(PASS.into()),
            )
            .unwrap();
        assert!(matches!(
            p.unpack(&s, Some("wrong horse battery".into())),
            Err(PackError::DecryptFailed)
        ));
        // flip one stroke in every region: flags, iterations, salt, iv, body
        let bytes = ByteStrokes.decode(&s, 1 << 20).unwrap();
        for i in [9, 20, 30, bytes.len() - 1] {
            let mut b = bytes.clone();
            b[i] ^= 1;
            let r = p.unpack(&ByteStrokes.encode(&b), Some(PASS.into()));
            assert!(r.is_err(), "tamper at {i} not detected");
        }
    }

    #[test]
    fn missing_passphrase_and_bad_headers() {
        let gz = Gzip::default();
        let p = packer(&gz);
        assert!(matches!(
            p.pack(
                b"x",
                Options {
                    compress: false,
                    encrypt: true,
                    release: 0
                },
                None
            ),
            Err(PackError::Passphrase(_))
        ));
        let (s, _) = p
            .pack(
                b"x",
                Options {
                    compress: false,
                    encrypt: true,
                    release: 0,
                },
                Some(PASS.into()),
            )
            .unwrap();
        assert!(matches!(p.unpack(&s, None), Err(PackError::Passphrase(_))));
        let enc = |b: &[u8]| ByteStrokes.encode(b);
        assert!(matches!(
            p.unpack(&enc(b"XYZ\x01\x00"), None),
            Err(PackError::Format(_))
        ));
        assert!(matches!(
            p.unpack(&enc(b"SPK\x04\x00"), None),
            Err(PackError::Format(_))
        ));
        assert!(matches!(
            p.unpack(&enc(b"SPK\x01\x04"), None),
            Err(PackError::WrongBase(_))
        ));
        assert!(matches!(
            p.unpack(&enc(b"SPK"), None),
            Err(PackError::Format(_))
        ));
        assert!(matches!(
            p.unpack(&enc(b"SPK\x01\x02short"), Some(PASS.into())),
            Err(PackError::Format(_))
        ));
    }

    #[test]
    fn rejects_low_or_huge_iteration_counts() {
        let gz = Gzip::default();
        let weak = Packer {
            iterations: 1,
            min_iterations: 1,
            ..packer(&gz)
        };
        let (s, _) = weak
            .pack(
                b"x",
                Options {
                    compress: false,
                    encrypt: true,
                    release: 0,
                },
                Some(PASS.into()),
            )
            .unwrap();
        assert!(matches!(
            packer(&gz).unpack(&s, Some(PASS.into())),
            Err(PackError::Format(_))
        ));
    }

    #[test]
    fn blocks_a_zip_bomb_pack() {
        let gz = Gzip::default();
        let p = packer(&gz);
        // Hand-build an unencrypted compressed pack that expands past the limit.
        let bomb = gz.compress(&vec![0u8; MAX_FILE_BYTES + 1]).unwrap();
        let mut bytes = b"SPK\x01\x01".to_vec();
        bytes.extend_from_slice(&bomb);
        assert!(matches!(
            p.unpack(&ByteStrokes.encode(&bytes), None),
            Err(PackError::TooLarge(_))
        ));
    }

    #[test]
    fn rejects_oversize_input() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let big = vec![0u8; MAX_FILE_BYTES + 1];
        assert!(matches!(
            p.pack(&big, Options::default(), None),
            Err(PackError::TooLarge(_))
        ));
    }

    #[test]
    fn delta_inputs_are_capped_below_u32() {
        // `delta::diff` writes COPY start/count and ADD length as u32, and the
        // Lean round trip (`Formal/Delta.lean`, `applyDelta_diffDelta`) assumes
        // the target under 2^32 bytes and the base under 2^32 lines. The cap
        // on both files is what guarantees it (a line has at least one byte).
        const { assert!(MAX_FILE_BYTES < u32::MAX as usize) };
        let gz = Gzip::default();
        let p = packer(&gz);
        let big = vec![b'\n'; MAX_FILE_BYTES + 1];
        let small = b"x\n".as_slice();
        for (data, base) in [(small, big.as_slice()), (big.as_slice(), small)] {
            assert!(matches!(
                p.pack_with_base(data, Some(base), Options::default(), None),
                Err(PackError::TooLarge(_))
            ));
        }
    }

    #[test]
    fn unencrypted_pack_with_hidden_trailing_data_is_rejected() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let (s, _) = p
            .pack(
                b"print('safe')",
                Options {
                    compress: true,
                    encrypt: false,
                    release: 0,
                },
                None,
            )
            .unwrap();
        let mut bytes = ByteStrokes.decode(&s, 1 << 20).unwrap();
        bytes.extend_from_slice(b"rm -rf /");
        assert!(matches!(
            p.unpack_bytes(&bytes, None),
            Err(PackError::Format(_))
        ));
    }

    fn app_code(edit: &str) -> Vec<u8> {
        let mut s: String = (0..3000)
            .map(|i| format!("export const item{i} = make({i}, \"name {i}\");\n"))
            .collect();
        s.insert_str(s.len() / 2, edit);
        s.into_bytes()
    }

    #[test]
    fn delta_pack_round_trips_and_is_tiny() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let base = app_code("");
        let next = app_code("// fixed a typo\n");
        for opts in all_options() {
            let (full, _) = p.pack(&next, opts, Some(PASS.into())).unwrap();
            let (d, _) = p
                .pack_with_base(&next, Some(&base), opts, Some(PASS.into()))
                .unwrap();
            assert!(d.iter().all(|b| b"\\|/ ".contains(b)));
            assert!(
                d.len() * 20 < full.len(),
                "{opts:?}: {} vs {}",
                d.len(),
                full.len()
            );
            let (back, _) = p
                .unpack_with_base(&d, Some(&base), Some(PASS.into()))
                .unwrap();
            assert_eq!(back, next, "{opts:?}");
        }
    }

    #[test]
    fn full_packs_keep_the_version_1_layout() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let o = Options {
            compress: true,
            encrypt: false,
            release: 0,
        };
        let (s, _) = p.pack(b"same bytes as before", o, None).unwrap();
        let bytes = ByteStrokes.decode(&s, 1 << 20).unwrap();
        assert_eq!(&bytes[..5], b"SPK\x01\x01");
        assert!(!Packer::is_delta(&bytes));
    }

    fn enc() -> Options {
        Options {
            compress: true,
            encrypt: true,
            release: 0,
        }
    }

    #[test]
    fn key_file_packs_round_trip_without_derivation() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let key = crate::cipher::Key::generate().unwrap();
        let data = app_code("");
        let (s, tp) = p.pack(&data, enc(), Some(Secret::Key(&key))).unwrap();
        let (back, tu) = p.unpack(&s, Some(Secret::Key(&key))).unwrap();
        assert_eq!(back, data);
        assert_eq!(tp.key, Duration::ZERO, "no slow step when packing");
        assert_eq!(tu.key, Duration::ZERO, "no slow step when unpacking");
        let bytes = ByteStrokes.decode(&s, 1 << 22).unwrap();
        assert_eq!(Packer::needs(&bytes), Needs::KeyFile);
        // header: magic, version, flags, iv: 24 bytes shorter than passphrase packs
        let (pw, _) = p.pack(&data, enc(), Some(PASS.into())).unwrap();
        let pw = ByteStrokes.decode(&pw, 1 << 22).unwrap();
        assert_eq!(Packer::needs(&pw), Needs::Passphrase);
        assert_eq!(pw.len() - bytes.len(), 4 + SALT_BYTES);
    }

    #[test]
    fn key_file_packs_reject_the_wrong_secret() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let key = crate::cipher::Key::generate().unwrap();
        let other = crate::cipher::Key::generate().unwrap();
        let (s, _) = p.pack(b"secret", enc(), Some(Secret::Key(&key))).unwrap();
        assert!(matches!(
            p.unpack(&s, Some(Secret::Key(&other))),
            Err(PackError::DecryptFailed)
        ));
        assert!(matches!(
            p.unpack(&s, Some(PASS.into())),
            Err(PackError::Passphrase(_))
        ));
        assert!(matches!(p.unpack(&s, None), Err(PackError::Passphrase(_))));
        let (pw, _) = p.pack(b"secret", enc(), Some(PASS.into())).unwrap();
        assert!(matches!(
            p.unpack(&pw, Some(Secret::Key(&key))),
            Err(PackError::Passphrase(_))
        ));
    }

    #[test]
    fn key_file_pack_tampering_and_flag_flips_fail() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let key = crate::cipher::Key::generate().unwrap();
        let (s, _) = p
            .pack(b"print('safe')", enc(), Some(Secret::Key(&key)))
            .unwrap();
        let bytes = ByteStrokes.decode(&s, 1 << 20).unwrap();
        for i in 5..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert!(
                p.unpack_bytes(&b, Some(Secret::Key(&key))).is_err(),
                "byte {i}"
            );
        }
        // clearing KEYED makes it look like a passphrase pack: still refused
        let mut b = bytes.clone();
        b[4] &= !KEYED;
        assert!(p.unpack_bytes(&b, Some(PASS.into())).is_err());
        // KEYED without ENCRYPTED is malformed
        assert!(matches!(
            p.unpack_bytes(b"SPK\x01\x08data", None),
            Err(PackError::Format(_))
        ));
        // too short for a keyed header
        assert!(matches!(
            p.unpack_bytes(b"SPK\x01\x0a\x00\x01", Some(Secret::Key(&key))),
            Err(PackError::Format(_))
        ));
    }

    #[test]
    fn delta_and_key_file_mix_with_passphrase_bases() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let key = crate::cipher::Key::generate().unwrap();
        let base = app_code("");
        let next = app_code("// keyed update\n");
        let (d, _) = p
            .pack_with_base(&next, Some(&base), enc(), Some(Secret::Key(&key)))
            .unwrap();
        let (back, t) = p
            .unpack_with_base(&d, Some(&base), Some(Secret::Key(&key)))
            .unwrap();
        assert_eq!(back, next);
        assert_eq!(t.key, Duration::ZERO);
    }

    fn released(n: u64) -> Options {
        Options {
            release: n,
            ..enc()
        }
    }

    #[test]
    fn release_number_round_trips_for_every_mode() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let key = crate::cipher::Key::generate().unwrap();
        let base = app_code("");
        let next = app_code("// v7\n");
        for secret in [Secret::Key(&key), PASS.into()] {
            let (s, _) = p.pack(&next, released(7), Some(secret)).unwrap();
            let bytes = ByteStrokes.decode(&s, 1 << 22).unwrap();
            assert_eq!(p.unpack_bytes(&bytes, Some(secret)).unwrap().0, next);
            assert_eq!(Packer::release_of(&bytes), 7);
            let (d, _) = p
                .pack_with_base(&next, Some(&base), released(u64::MAX), Some(secret))
                .unwrap();
            let db = ByteStrokes.decode(&d, 1 << 22).unwrap();
            let back = p.unpack_bytes_with_base(&db, Some(&base), Some(secret));
            assert_eq!(back.unwrap().0, next);
            assert_eq!(Packer::release_of(&db), u64::MAX);
        }
        let (plain, _) = p.pack(b"x", enc(), Some(PASS.into())).unwrap();
        assert_eq!(
            Packer::release_of(&ByteStrokes.decode(&plain, 1 << 20).unwrap()),
            0
        );
    }

    #[test]
    fn release_number_is_tamper_proof() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let key = crate::cipher::Key::generate().unwrap();
        for secret in [Secret::Key(&key), PASS.into()] {
            let (s, _) = p.pack(b"code", released(5), Some(secret)).unwrap();
            let bytes = ByteStrokes.decode(&s, 1 << 20).unwrap();
            // raise it (to dodge a rollback check) or lower it: both fail
            for n in [6u64, 4, 1 << 40] {
                let mut b = bytes.clone();
                b[5..13].copy_from_slice(&n.to_be_bytes());
                assert!(p.unpack_bytes(&b, Some(secret)).is_err(), "release {n}");
            }
            // strip the release flag and the number: fails too
            let mut b = bytes.clone();
            b[4] &= !RELEASED;
            b.drain(5..13);
            assert!(p.unpack_bytes(&b, Some(secret)).is_err());
        }
    }

    #[test]
    fn malformed_release_headers_are_rejected() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let fmt = |r: Result<(Vec<u8>, Timings), PackError>| matches!(r, Err(PackError::Format(_)));
        assert!(
            fmt(p.unpack_bytes(b"SPK\x01\x10\x00\x00", None)),
            "truncated"
        );
        let mut zero = b"SPK\x01\x10".to_vec();
        zero.extend_from_slice(&0u64.to_be_bytes());
        assert!(fmt(p.unpack_bytes(&zero, None)), "release 0");
    }

    #[test]
    fn delta_needs_the_right_base() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let o = Options {
            compress: true,
            encrypt: true,
            release: 0,
        };
        let base = app_code("");
        let next = app_code("// change\n");
        let (d, _) = p
            .pack_with_base(&next, Some(&base), o, Some(PASS.into()))
            .unwrap();
        let fmt =
            |r: Result<(Vec<u8>, Timings), PackError>| matches!(r, Err(PackError::WrongBase(_)));
        assert!(fmt(p.unpack(&d, Some(PASS.into()))), "no base");
        assert!(
            fmt(p.unpack_with_base(&d, Some(&app_code("// other\n")), Some(PASS.into()))),
            "wrong base"
        );
        let (full, _) = p.pack(&next, o, Some(PASS.into())).unwrap();
        assert!(
            fmt(p.unpack_with_base(&full, Some(&base), Some(PASS.into()))),
            "base on a full pack"
        );
    }

    #[test]
    fn tampered_delta_pack_fails_authentication() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let o = Options {
            compress: true,
            encrypt: true,
            release: 0,
        };
        let base = app_code("");
        let (d, _) = p
            .pack_with_base(&app_code("// x\n"), Some(&base), o, Some(PASS.into()))
            .unwrap();
        let bytes = ByteStrokes.decode(&d, 1 << 20).unwrap();
        // flags byte (turning delta off) and a body byte are both authenticated
        for i in [4, bytes.len() - 1] {
            let mut b = bytes.clone();
            b[i] ^= DELTA;
            assert!(
                p.unpack_bytes_with_base(&b, Some(&base), Some(PASS.into()))
                    .is_err(),
                "at {i}"
            );
        }
    }

    #[test]
    fn unpack_bytes_rejects_oversize_packs() {
        let gz = Gzip::default();
        let p = packer(&gz);
        let mut big = b"SPK\x01\x00".to_vec();
        big.resize(MAX_PACK_BYTES + 1, 0);
        assert!(matches!(
            p.unpack_bytes(&big, None),
            Err(PackError::TooLarge(_))
        ));
    }

    // ---- signatures ------------------------------------------------------

    fn keyed_opts() -> Options {
        Options {
            compress: true,
            encrypt: true,
            release: 7,
        }
    }

    /// Hybrid by default: every signature test below runs with both halves.
    fn signed_pair() -> (SignKey, VerifyKey) {
        pair_of(Scheme::Hybrid)
    }

    fn pair_of(scheme: Scheme) -> (SignKey, VerifyKey) {
        let k = SignKey::generate(scheme).unwrap();
        let v = k.verify_key();
        (k, v)
    }

    #[test]
    fn signed_pack_round_trips_and_is_verified() {
        let gz = Gzip::default();
        let (sk, vk) = signed_pair();
        let key = Key::generate().unwrap();
        let signer = Packer {
            signer: Some(&sk),
            ..packer(&gz)
        };
        let device = Packer {
            verifier: Some(&vk),
            ..packer(&gz)
        };
        let (s, _) = signer
            .pack(b"app", keyed_opts(), Some(Secret::Key(&key)))
            .unwrap();
        let bytes = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        assert!(Packer::is_signed(&bytes));
        assert_eq!(Packer::release_of(&bytes), 7);
        let (out, _) = device.unpack(&s, Some(Secret::Key(&key))).unwrap();
        assert_eq!(out, b"app");
        // Without a verifier a signed pack still opens (signature unchecked).
        assert!(packer(&gz).unpack(&s, Some(Secret::Key(&key))).is_ok());
    }

    #[test]
    fn device_refuses_unsigned_and_foreign_packs() {
        let gz = Gzip::default();
        let (_, vk) = signed_pair();
        let (other, _) = signed_pair();
        let key = Key::generate().unwrap();
        let device = Packer {
            verifier: Some(&vk),
            ..packer(&gz)
        };
        // A captured device holds the encryption key: it can make packs, but
        // not with the build server's signature.
        let (unsigned, _) = packer(&gz)
            .pack(b"evil", keyed_opts(), Some(Secret::Key(&key)))
            .unwrap();
        assert!(matches!(
            device.unpack(&unsigned, Some(Secret::Key(&key))),
            Err(PackError::Signature(_))
        ));
        let forged_signer = Packer {
            signer: Some(&other),
            ..packer(&gz)
        };
        let (forged, _) = forged_signer
            .pack(b"evil", keyed_opts(), Some(Secret::Key(&key)))
            .unwrap();
        assert!(matches!(
            device.unpack(&forged, Some(Secret::Key(&key))),
            Err(PackError::Signature(_))
        ));
    }

    #[test]
    fn every_byte_of_a_signed_pack_is_covered() {
        let gz = Gzip::default();
        let (sk, vk) = signed_pair();
        let key = Key::generate().unwrap();
        let signer = Packer {
            signer: Some(&sk),
            ..packer(&gz)
        };
        // No secret for the device here: only the signature can refuse.
        let device = Packer {
            verifier: Some(&vk),
            ..packer(&gz)
        };
        let (s, _) = signer
            .pack(b"app code", keyed_opts(), Some(Secret::Key(&key)))
            .unwrap();
        let bytes = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            let r = device.unpack_bytes(&b, Some(Secret::Key(&key)));
            assert!(r.is_err(), "byte {i} changed and still accepted");
        }
    }

    #[test]
    fn signature_cannot_be_stripped_or_truncated() {
        let gz = Gzip::default();
        let (sk, vk) = signed_pair();
        let key = Key::generate().unwrap();
        let signer = Packer {
            signer: Some(&sk),
            ..packer(&gz)
        };
        let device = Packer {
            verifier: Some(&vk),
            ..packer(&gz)
        };
        let (s, _) = signer
            .pack(b"app", keyed_opts(), Some(Secret::Key(&key)))
            .unwrap();
        let bytes = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        // Drop the signature and clear the flags: the device wants a signature.
        let mut stripped = bytes[..bytes.len() - Scheme::Hybrid.signature_bytes()].to_vec();
        stripped[4] &= !(SIGNED | HYBRID);
        assert!(matches!(
            device.unpack_bytes(&stripped, Some(Secret::Key(&key))),
            Err(PackError::Signature(_))
        ));
        // And a device without a verifier still refuses: the flag is in the
        // encrypted header's authentication.
        assert!(matches!(
            packer(&gz).unpack_bytes(&stripped, Some(Secret::Key(&key))),
            Err(PackError::DecryptFailed)
        ));
        // Cut short: no room for a signature.
        assert!(matches!(
            device.unpack_bytes(&bytes[..13 + 10], Some(Secret::Key(&key))),
            Err(PackError::Signature(_))
        ));
    }

    #[test]
    fn signed_delta_needs_signed_base() {
        let gz = Gzip::default();
        let (sk, vk) = signed_pair();
        let key = Key::generate().unwrap();
        let signer = Packer {
            signer: Some(&sk),
            ..packer(&gz)
        };
        let device = Packer {
            verifier: Some(&vk),
            ..packer(&gz)
        };
        let base = app_code("");
        let next = app_code("// change\n");
        let (d, _) = signer
            .pack_with_base(&next, Some(&base), keyed_opts(), Some(Secret::Key(&key)))
            .unwrap();
        let (out, _) = device
            .unpack_with_base(&d, Some(&base), Some(Secret::Key(&key)))
            .unwrap();
        assert_eq!(out, next);
    }

    fn sign_with(sk: &SignKey, opts: Options, key: &Key) -> Vec<u8> {
        let gz = Gzip::default();
        let signer = Packer {
            signer: Some(sk),
            ..packer(&gz)
        };
        let (s, _) = signer.pack(b"app", opts, Some(Secret::Key(key))).unwrap();
        ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap()
    }

    #[test]
    fn pack_flags_and_size_say_which_signature() {
        let key = Key::generate().unwrap();
        let (hk, _) = pair_of(Scheme::Hybrid);
        let (ck, _) = pair_of(Scheme::Ed25519);
        let hybrid = sign_with(&hk, keyed_opts(), &key);
        let classic = sign_with(&ck, keyed_opts(), &key);
        assert_eq!(hybrid[4] & (SIGNED | HYBRID), SIGNED | HYBRID);
        assert_eq!(classic[4] & (SIGNED | HYBRID), SIGNED);
        assert_eq!(Packer::signature_scheme(&hybrid), Some(Scheme::Hybrid));
        assert_eq!(Packer::signature_scheme(&classic), Some(Scheme::Ed25519));
        assert_eq!(hybrid.len() - classic.len(), 3309, "ML-DSA-65 signature");
    }

    #[test]
    fn hybrid_device_refuses_classic_packs_even_from_its_own_ed25519_key() {
        // A quantum attacker who could forge Ed25519 must not be able to send
        // an Ed25519-only pack to a device that holds a hybrid key.
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (hk, hv) = pair_of(Scheme::Hybrid);
        let classic_same_ed =
            SignKey::from_key_file(&hk.to_key_file().lines().nth(1).unwrap().as_bytes()[8..])
                .unwrap();
        assert_eq!(classic_same_ed.scheme(), Scheme::Ed25519);
        let device = Packer {
            verifier: Some(&hv),
            ..packer(&gz)
        };
        for opts in [keyed_opts(), Options::default()] {
            let secret = opts.encrypt.then_some(Secret::Key(&key));
            let downgraded = sign_with(&classic_same_ed, opts, &key);
            let err = device.unpack_bytes(&downgraded, secret).unwrap_err();
            assert!(
                err.to_string().contains("requires ed25519+ml-dsa-65"),
                "{err}"
            );
        }
    }

    #[test]
    fn post_quantum_half_cannot_be_stripped() {
        // Cut the ML-DSA signature off and clear the HYBRID flag: the flag is
        // under the Ed25519 signature, so even a classic device refuses.
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (hk, hv) = pair_of(Scheme::Hybrid);
        let classic_v =
            VerifyKey::from_key_file(&hv.to_key_file().lines().nth(1).unwrap().as_bytes()[8..])
                .unwrap();
        for opts in [keyed_opts(), Options::default()] {
            let bytes = sign_with(&hk, opts, &key);
            let mut stripped = bytes[..bytes.len() - 3309].to_vec();
            stripped[4] &= !HYBRID;
            for v in [&hv, &classic_v] {
                let device = Packer {
                    verifier: Some(v),
                    ..packer(&gz)
                };
                let secret = opts.encrypt.then_some(Secret::Key(&key));
                assert!(matches!(
                    device.unpack_bytes(&stripped, secret),
                    Err(PackError::Signature(_))
                ));
            }
        }
    }

    #[test]
    fn classic_devices_accept_hybrid_packs_during_migration() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (hk, hv) = pair_of(Scheme::Hybrid);
        let classic_v =
            VerifyKey::from_key_file(&hv.to_key_file().lines().nth(1).unwrap().as_bytes()[8..])
                .unwrap();
        let device = Packer {
            verifier: Some(&classic_v),
            ..packer(&gz)
        };
        let bytes = sign_with(&hk, keyed_opts(), &key);
        let (out, _) = device
            .unpack_bytes(&bytes, Some(Secret::Key(&key)))
            .unwrap();
        assert_eq!(out, b"app");
        // ...but a classic device still refuses a hybrid pack by another key.
        let (other, _) = pair_of(Scheme::Hybrid);
        let forged = sign_with(&other, keyed_opts(), &key);
        assert!(
            device
                .unpack_bytes(&forged, Some(Secret::Key(&key)))
                .is_err()
        );
    }

    #[test]
    fn classic_signing_still_works() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (ck, cv) = pair_of(Scheme::Ed25519);
        let device = Packer {
            verifier: Some(&cv),
            ..packer(&gz)
        };
        let bytes = sign_with(&ck, keyed_opts(), &key);
        assert!(device.unpack_bytes(&bytes, Some(Secret::Key(&key))).is_ok());
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            assert!(
                device.unpack_bytes(&b, Some(Secret::Key(&key))).is_err(),
                "byte {i}"
            );
        }
    }

    #[test]
    fn hybrid_flag_needs_signed_flag() {
        let gz = Gzip::default();
        let (s, _) = packer(&gz).pack(b"x", Options::default(), None).unwrap();
        let mut bytes = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        bytes[4] |= HYBRID;
        let err = packer(&gz).unpack_bytes(&bytes, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("signature flags without the signed flag"),
            "{err}"
        );
    }

    #[test]
    fn unsigned_packs_are_unchanged() {
        // Packs made without a signer keep the old format byte for byte.
        let gz = Gzip::default();
        let (s, _) = packer(&gz).pack(b"x", Options::default(), None).unwrap();
        let bytes = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        assert_eq!(bytes, b"SPK\x01\x00x");
    }

    /// The signature flags, all eight combinations: exactly the four that
    /// `scheme_flags` writes are accepted, each as its own scheme (the
    /// table `formal/Formal/Schemes.lean` proves, `packScheme_flags`).
    #[test]
    fn scheme_flags_are_canonical() {
        let mut accepted = 0;
        for f in 0..8u8 {
            let flags = (if f & 1 != 0 { SIGNED } else { 0 })
                | (if f & 2 != 0 { HYBRID } else { 0 })
                | (if f & 4 != 0 { ML_DSA_87 } else { 0 });
            match scheme_of_flags(flags) {
                Ok(s) => {
                    accepted += 1;
                    assert_eq!(scheme_flags(s), flags, "{flags:#010b}");
                }
                Err(e) => assert!(matches!(e, PackError::Format(_)), "{flags:#010b}"),
            }
        }
        assert_eq!(accepted, 5);
        for s in [
            None,
            Some(Scheme::Ed25519),
            Some(Scheme::Hybrid),
            Some(Scheme::Hybrid87),
            Some(Scheme::MlDsa87),
        ] {
            assert_eq!(scheme_of_flags(scheme_flags(s)).unwrap(), s);
            // Other flag bits don't change the scheme.
            assert_eq!(
                scheme_of_flags(scheme_flags(s) | COMPRESSED | RELEASED).unwrap(),
                s
            );
        }
    }

    #[test]
    fn ml_dsa_87_packs_round_trip() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (k87, v87) = pair_of(Scheme::Hybrid87);
        let (ck, _) = pair_of(Scheme::Ed25519);
        for opts in [keyed_opts(), Options::default()] {
            let secret = opts.encrypt.then_some(Secret::Key(&key));
            let bytes = sign_with(&k87, opts, &key);
            assert_eq!(bytes[4] & SCHEME_FLAGS, SIGNED | HYBRID | ML_DSA_87);
            assert_eq!(Packer::signature_scheme(&bytes), Some(Scheme::Hybrid87));
            let classic = sign_with(&ck, opts, &key);
            assert_eq!(bytes.len() - classic.len(), 4627, "ML-DSA-87 signature");
            let device = Packer {
                verifier: Some(&v87),
                ..packer(&gz)
            };
            let (out, _) = device.unpack_bytes(&bytes, secret).unwrap();
            assert_eq!(out, b"app");
        }
    }

    #[test]
    fn pure_ml_dsa_87_packs_round_trip_and_refuse_every_other_scheme() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (kp, vp) = pair_of(Scheme::MlDsa87);
        let (ck, _) = pair_of(Scheme::Ed25519);
        for opts in [keyed_opts(), Options::default()] {
            let secret = opts.encrypt.then_some(Secret::Key(&key));
            let bytes = sign_with(&kp, opts, &key);
            assert_eq!(bytes[4] & SCHEME_FLAGS, SIGNED | ML_DSA_87);
            assert_eq!(Packer::signature_scheme(&bytes), Some(Scheme::MlDsa87));
            let classic = sign_with(&ck, opts, &key);
            assert_eq!(bytes.len() - classic.len(), 4627 - 64, "no Ed25519 part");
            let device = Packer {
                verifier: Some(&vp),
                ..packer(&gz)
            };
            let (out, _) = device.unpack_bytes(&bytes, secret).unwrap();
            assert_eq!(out, b"app");
            // Any flipped byte, header or signature, is refused.
            for i in [3, 4, 10, bytes.len() - 4627, bytes.len() - 1] {
                let mut b = bytes.clone();
                b[i] ^= 0x01;
                assert!(device.unpack_bytes(&b, secret).is_err(), "byte {i}");
            }
            // Unsigned, or with the signature cut off: refused.
            let mut stripped = bytes[..bytes.len() - 4627].to_vec();
            stripped[4] &= !SCHEME_FLAGS;
            assert!(device.unpack_bytes(&stripped, secret).is_err());
        }
        // A pure device refuses every other scheme, and every other device
        // refuses pure packs.
        let pure = sign_with(&kp, keyed_opts(), &key);
        let secret = || Some(Secret::Key(&key));
        let device = |v| Packer {
            verifier: Some(v),
            ..packer(&gz)
        };
        for other in [Scheme::Ed25519, Scheme::Hybrid, Scheme::Hybrid87] {
            let (k, v) = pair_of(other);
            let theirs = sign_with(&k, keyed_opts(), &key);
            let err = device(&vp).unpack_bytes(&theirs, secret()).unwrap_err();
            assert!(
                err.to_string().contains("requires ml-dsa-87"),
                "{other:?}: {err}"
            );
            let theirs_device = Packer {
                verifier: Some(&v),
                ..packer(&gz)
            };
            assert!(
                theirs_device.unpack_bytes(&pure, secret()).is_err(),
                "{other:?}"
            );
        }
        // Claiming hybrid on a pure pack: the length and the signed flags
        // both differ, so nothing verifies.
        let (_, v87) = pair_of(Scheme::Hybrid87);
        let mut claimed = pure.clone();
        claimed[4] |= HYBRID;
        assert!(device(&vp).unpack_bytes(&claimed, secret()).is_err());
        assert!(device(&v87).unpack_bytes(&claimed, secret()).is_err());
    }

    #[test]
    fn levels_never_stand_in_for_each_other() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let secret = || Some(Secret::Key(&key));
        let (k65, v65) = pair_of(Scheme::Hybrid);
        let (k87, v87) = pair_of(Scheme::Hybrid87);
        let (kc, _) = pair_of(Scheme::Ed25519);
        let p65 = sign_with(&k65, keyed_opts(), &key);
        let p87 = sign_with(&k87, keyed_opts(), &key);
        let pc = sign_with(&kc, keyed_opts(), &key);
        let device = |v| Packer {
            verifier: Some(v),
            ..packer(&gz)
        };
        // An ML-DSA-87 device: ML-DSA-65 and Ed25519-only packs are downgrades.
        for (pack, why) in [(&p65, "ml-dsa-65"), (&pc, "Ed25519")] {
            let err = device(&v87).unpack_bytes(pack, secret()).unwrap_err();
            assert!(
                err.to_string().contains("requires ed25519+ml-dsa-87"),
                "{why}: {err}"
            );
        }
        // An ML-DSA-65 device can't check an ML-DSA-87 half, so it refuses.
        let err = device(&v65).unpack_bytes(&p87, secret()).unwrap_err();
        assert!(
            err.to_string().contains("requires ed25519+ml-dsa-65"),
            "{err}"
        );
    }

    #[test]
    fn ml_dsa_87_flag_cannot_be_cleared_or_set() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (k65, v65) = pair_of(Scheme::Hybrid);
        let (k87, v87) = pair_of(Scheme::Hybrid87);
        let p87 = sign_with(&k87, keyed_opts(), &key);
        let p65 = sign_with(&k65, keyed_opts(), &key);
        let device = |v| Packer {
            verifier: Some(v),
            ..packer(&gz)
        };
        // Clear the bit on an ML-DSA-87 pack, with or without cutting it to
        // the ML-DSA-65 length: the flag is signed, so every device refuses.
        let mut cleared = p87.clone();
        cleared[4] &= !ML_DSA_87;
        let cut = {
            let mut c = p87[..p87.len() - (4691 - 3373)].to_vec();
            c[4] &= !ML_DSA_87;
            c
        };
        let mut set = p65.clone();
        set[4] |= ML_DSA_87;
        for bytes in [&cleared, &cut, &set] {
            for v in [&v65, &v87] {
                assert!(
                    device(v)
                        .unpack_bytes(bytes, Some(Secret::Key(&key)))
                        .is_err()
                );
            }
        }
        // Clearing HYBRID turns the claim into pure ML-DSA-87: a hybrid
        // device refuses the scheme outright.
        let mut lone = p87.clone();
        lone[4] &= !HYBRID;
        let err = device(&v87)
            .unpack_bytes(&lone, Some(Secret::Key(&key)))
            .unwrap_err();
        assert!(
            err.to_string().contains("requires ed25519+ml-dsa-87"),
            "{err}"
        );
        let (s, _) = packer(&gz).pack(b"x", Options::default(), None).unwrap();
        let mut unsigned = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        unsigned[4] |= HYBRID | ML_DSA_87;
        let err = packer(&gz).unpack_bytes(&unsigned, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("signature flags without the signed flag"),
            "{err}"
        );
    }

    #[test]
    fn classic_devices_accept_ml_dsa_87_packs_during_migration() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (k87, v87) = pair_of(Scheme::Hybrid87);
        let classic_v =
            VerifyKey::from_key_file(&v87.to_key_file().lines().nth(1).unwrap().as_bytes()[8..])
                .unwrap();
        let device = Packer {
            verifier: Some(&classic_v),
            ..packer(&gz)
        };
        let bytes = sign_with(&k87, keyed_opts(), &key);
        assert!(device.unpack_bytes(&bytes, Some(Secret::Key(&key))).is_ok());
        let mut bad = bytes.clone();
        bad[bytes.len() - 4627 - 1] ^= 1; // last byte of the Ed25519 half
        assert!(device.unpack_bytes(&bad, Some(Secret::Key(&key))).is_err());
    }

    fn suite_packer(gz: &Gzip, suite: HashSuite) -> Packer<'_> {
        Packer {
            suite,
            min_suite: suite,
            ..packer(gz)
        }
    }

    #[test]
    fn every_suite_round_trips_every_option() {
        let gz = Gzip::default();
        let data = b"suite test\n\x00\xff".repeat(20);
        for suite in HashSuite::ALL {
            let p = suite_packer(&gz, suite);
            for opts in all_options() {
                let (strokes, _) = p.pack(&data, opts, Some(PASS.into())).unwrap();
                let bytes = ByteStrokes.decode(&strokes, MAX_PACK_BYTES).unwrap();
                assert_eq!(bytes[3], suite.version(), "{suite:?} {opts:?}");
                assert_eq!(Packer::suite_of(&bytes), Some(suite));
                assert!(Packer::is_pack(&bytes));
                let (back, _) = p.unpack(&strokes, Some(PASS.into())).unwrap();
                assert_eq!(back, data, "{suite:?} {opts:?}");
            }
            // key files and deltas too
            let key = Key::generate().unwrap();
            let base = b"line one\nline two\n".repeat(50);
            let new = [base.as_slice(), b"line three\n"].concat();
            let (s, _) = p
                .pack_with_base(&new, Some(&base), keyed_opts(), Some(Secret::Key(&key)))
                .unwrap();
            let (back, _) = p
                .unpack_with_base(&s, Some(&base), Some(Secret::Key(&key)))
                .unwrap();
            assert_eq!(back, new, "{suite:?} keyed delta");
        }
    }

    #[test]
    fn sha256_packs_are_unchanged() {
        // version 1 is what earlier builds wrote: "SPK" 1 flags payload
        let gz = Gzip::default();
        let opts = Options {
            compress: false,
            encrypt: false,
            release: 0,
        };
        let (s, _) = packer(&gz).pack(b"hi", opts, None).unwrap();
        let bytes = ByteStrokes.decode(&s, MAX_PACK_BYTES).unwrap();
        assert_eq!(bytes, b"SPK\x01\x00hi");
    }

    #[test]
    fn a_minimum_suite_refuses_weaker_packs_first() {
        let gz = Gzip::default();
        for made in HashSuite::ALL {
            let (s, _) = suite_packer(&gz, made)
                .pack(b"x", enc(), Some(PASS.into()))
                .unwrap();
            for min in HashSuite::ALL {
                let device = Packer {
                    min_suite: min,
                    ..packer(&gz)
                };
                // no passphrase given: a refusal must come from the suite
                // check, before any key derivation
                let r = device.unpack(&s, None);
                if made >= min {
                    assert!(
                        matches!(r, Err(PackError::Passphrase(_))),
                        "{made:?} >= {min:?}"
                    );
                    assert!(device.unpack(&s, Some(PASS.into())).is_ok());
                } else {
                    assert!(
                        matches!(&r, Err(PackError::Format(m)) if m.contains("pack uses")),
                        "{made:?} < {min:?}: {r:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_version_byte_cannot_be_changed() {
        let gz = Gzip::default();
        let key = Key::generate().unwrap();
        let (sk, vk) = signed_pair();
        for made in HashSuite::ALL {
            let p = suite_packer(&gz, made);
            let signer = Packer {
                signer: Some(&sk),
                ..suite_packer(&gz, made)
            };
            let (pass, _) = p.pack(b"secret", enc(), Some(PASS.into())).unwrap();
            let (keyed, _) = p
                .pack(b"secret", keyed_opts(), Some(Secret::Key(&key)))
                .unwrap();
            let (signed, _) = signer.pack(b"public", Options::default(), None).unwrap();
            for to in HashSuite::ALL.into_iter().filter(|&t| t != made) {
                let device = Packer {
                    verifier: Some(&vk),
                    ..suite_packer(&gz, HashSuite::Sha256)
                };
                let open = suite_packer(&gz, HashSuite::Sha256);
                let relabel = |s: &[u8]| {
                    let mut b = ByteStrokes.decode(s, MAX_PACK_BYTES).unwrap();
                    b[3] = to.version();
                    b
                };
                // passphrase: another PRF derives another key; keyed: the
                // header is AES-GCM associated data; signed: it is signed
                assert!(matches!(
                    open.unpack_bytes(&relabel(&pass), Some(PASS.into())),
                    Err(PackError::DecryptFailed)
                ));
                assert!(matches!(
                    open.unpack_bytes(&relabel(&keyed), Some(Secret::Key(&key))),
                    Err(PackError::DecryptFailed)
                ));
                assert!(matches!(
                    device.unpack_bytes(&relabel(&signed), None),
                    Err(PackError::Signature(_))
                ));
            }
        }
    }

    #[test]
    fn unknown_versions_are_refused() {
        let gz = Gzip::default();
        let p = packer(&gz);
        for v in [0u8, 4, 9, 255] {
            let bytes = [b"SPK".as_slice(), &[v, 0], b"data"].concat();
            assert!(!Packer::is_pack(&bytes));
            assert_eq!(Packer::suite_of(&bytes), None);
            let r = p.unpack_bytes(&bytes, None);
            assert!(
                matches!(&r, Err(PackError::Format(m)) if m.contains("unknown version")),
                "{v}: {r:?}"
            );
        }
    }
}
