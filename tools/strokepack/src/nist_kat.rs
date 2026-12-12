//! NIST known-answer tests for ML-DSA-65 and ML-DSA-87, the post-quantum
//! half of strokepack's hybrid signatures.
//!
//! The vectors are NIST's own ACVP test cases (usnistgov/ACVP-Server, pinned
//! commit; see `tests/vectors/extract_nist_ml_dsa.py` for the source and the
//! SHA-256 of each file). Only the cases matching how strokepack uses ML-DSA
//! are kept: ML-DSA-65 and ML-DSA-87, key generation from a 32-byte seed,
//! and the external "pure" interface with a context string. One module per
//! level runs the same tests (`kat_tests!`).
//!
//! Each test drives the same `ml-dsa` functions strokepack calls:
//! `ExpandedSigningKey::from_seed` (key files hold the seed),
//! `sign_randomized` (hedged signing, fed NIST's `rnd` through a fixed RNG),
//! and `verify_with_context`. A dependency upgrade that changes any answer
//! fails here.

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

fn hex(field: &str) -> Vec<u8> {
    if field == "-" {
        return vec![];
    }
    assert!(field.len().is_multiple_of(2), "odd hex length");
    (0..field.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&field[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The cases of one kind in `vectors`, as their fields (after the kind and tcId).
fn cases_in(vectors: &'static str, kind: &str) -> Vec<(u32, Vec<&'static str>)> {
    vectors
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == kind)
        .map(|f| (f[1].parse().expect("tcId"), f[2..].to_vec()))
        .collect()
}

/// An RNG that returns NIST's `rnd` once: hedged signing then uses exactly
/// the randomness the vector was made with.
struct Fixed(Option<[u8; 32]>);

impl TryRng for Fixed {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("ML-DSA asks for bytes only")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("ML-DSA asks for bytes only")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let rnd = self.0.take().expect("rnd is used once");
        assert_eq!(dst.len(), 32, "ML-DSA draws 32 bytes of rnd");
        dst.copy_from_slice(&rnd);
        Ok(())
    }
}
impl TryCryptoRng for Fixed {}

macro_rules! kat_tests {
    ($module:ident, $P:ident, $NAME:literal, $FILE:literal, $PK:expr, $SIG:expr,
     $CT:literal, $L:literal, $OMEGA:literal, $K:literal) => {
        mod $module {
            use super::{Fixed, hex};
            use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, $P};

            const VECTORS: &str = include_str!($FILE);

            /// The signing key for a NIST `sk` (expanded form, which NIST gives).
            #[allow(deprecated)] // from_expanded: the only way to load NIST's sk
            fn signing_key(sk: &[u8]) -> ExpandedSigningKey<$P> {
                let enc = sk.try_into().expect("NIST sk has the expanded-key length");
                ExpandedSigningKey::<$P>::from_expanded(&enc)
            }

            fn cases(kind: &str) -> Vec<(u32, Vec<&'static str>)> {
                super::cases_in(VECTORS, kind)
            }

            #[test]
            fn the_vector_file_is_complete() {
                assert!(VECTORS.contains(&format!("# NIST ACVP {} vectors", $NAME)));
                assert!(
                    VECTORS
                        .contains("usnistgov/ACVP-Server@c719d09ba78c58c8a2083f0967c23fafb2e088bc")
                );
                assert_eq!(cases("keygen").len(), 25);
                assert_eq!(cases("sign").len(), 30);
                assert_eq!(cases("verify").len(), 15);
                let fails = cases("verify")
                    .iter()
                    .filter(|(_, f)| f[4] == "fail")
                    .count();
                assert!(fails > 0 && fails < 15, "both outcomes are covered");
            }

            #[test]
            #[allow(deprecated)] // to_expanded: to compare with NIST's sk
            fn key_generation_matches_nist() {
                for (tc, f) in cases("keygen") {
                    let seed = B32::try_from(hex(f[0]).as_slice()).expect("32-byte seed");
                    let key = ExpandedSigningKey::<$P>::from_seed(&seed);
                    assert_eq!(
                        key.verifying_key().encode().as_slice(),
                        hex(f[1]),
                        "pk, tcId {tc}"
                    );
                    assert_eq!(key.to_expanded().as_slice(), hex(f[2]), "sk, tcId {tc}");
                    // Our key encoding has room for it.
                    assert_eq!(hex(f[1]).len(), $PK);
                }
            }

            #[test]
            fn signing_matches_nist() {
                let (mut hedged, mut deterministic) = (0, 0);
                for (tc, f) in cases("sign") {
                    let key = signing_key(&hex(f[0]));
                    let (message, context) = (hex(f[1]), hex(f[2]));
                    let sig = if f[3] == "deterministic" {
                        deterministic += 1;
                        key.sign_deterministic(&message, &context)
                    } else {
                        hedged += 1;
                        let rnd: [u8; 32] = hex(f[3]).try_into().expect("32-byte rnd");
                        // The path strokepack signs with (hedged, FIPS 204 Algorithm 2).
                        key.sign_randomized(&message, &context, &mut Fixed(Some(rnd)))
                    }
                    .expect("signing");
                    assert_eq!(sig.encode().as_slice(), hex(f[4]), "signature, tcId {tc}");
                    assert_eq!(hex(f[4]).len(), $SIG);
                    // And it verifies under the matching public key.
                    assert!(
                        key.verifying_key()
                            .verify_with_context(&message, &context, &sig),
                        "tcId {tc}"
                    );
                }
                assert_eq!((hedged, deterministic), (15, 15));
            }

            #[test]
            fn verification_matches_nist() {
                for (tc, f) in cases("verify") {
                    let pk = EncodedVerifyingKey::<$P>::try_from(hex(f[0]).as_slice())
                        .expect("NIST pk has the public-key length");
                    let key = ml_dsa::VerifyingKey::<$P>::decode(&pk);
                    let (message, context) = (hex(f[1]), hex(f[2]));
                    // Decoding is part of verifying: a malformed signature is a "fail".
                    let got = EncodedSignature::<$P>::try_from(hex(f[3]).as_slice())
                        .ok()
                        .and_then(|enc| ml_dsa::Signature::<$P>::decode(&enc))
                        .is_some_and(|sig| key.verify_with_context(&message, &context, &sig));
                    assert_eq!(got, f[4] == "pass", "tcId {tc}");
                }
            }

            // ── Edge cases NIST's vectors don't spell out ─────────────────────────────
            //
            // Signature layout (FIPS 204): c̃ (λ/4 bytes) | z (ℓ × 256 coefficients ×
            // 20 bits; γ1 = 2^19 for both levels) | hint (ω index bytes, then k
            // cumulative counts). ML-DSA-65: c̃ 48, ℓ 5, ω 55, k 6. ML-DSA-87: c̃ 64,
            // ℓ 7, ω 75, k 8.

            const C_TILDE: usize = $CT;
            const OMEGA: usize = $OMEGA;
            const K: usize = $K;
            const HINT: usize = $SIG - OMEGA - K;

            #[test]
            fn layout_adds_up() {
                assert_eq!(C_TILDE + $L * 256 * 20 / 8 + OMEGA + K, $SIG);
            }

            /// A key from the first NIST key-generation case, so these are reproducible.
            fn nist_key() -> ExpandedSigningKey<$P> {
                let (_, f) = cases("keygen").into_iter().next().expect("a keygen case");
                ExpandedSigningKey::<$P>::from_seed(&B32::try_from(hex(f[0]).as_slice()).unwrap())
            }

            /// Whether `sig` (raw bytes) decodes and verifies.
            fn accepts(key: &ExpandedSigningKey<$P>, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                EncodedSignature::<$P>::try_from(sig)
                    .ok()
                    .and_then(|enc| ml_dsa::Signature::<$P>::decode(&enc))
                    .is_some_and(|s| key.verifying_key().verify_with_context(msg, ctx, &s))
            }

            /// A deterministic signature over `msg` whose hint section has a row with at
            /// least two hints and room left (found by trying a few messages).
            fn signature_with_hints(key: &ExpandedSigningKey<$P>) -> (Vec<u8>, Vec<u8>) {
                for n in 0u32..200 {
                    let msg = n.to_be_bytes().to_vec();
                    let sig = key
                        .sign_deterministic(&msg, b"ctx")
                        .unwrap()
                        .encode()
                        .to_vec();
                    let counts = &sig[HINT + OMEGA..];
                    let row = (0..K).any(|i| {
                        let start = if i == 0 { 0 } else { counts[i - 1] };
                        counts[i] >= start + 2
                    });
                    if row && (counts[K - 1] as usize) < OMEGA {
                        return (msg, sig);
                    }
                }
                panic!("no signature with a two-hint row");
            }

            #[test]
            fn empty_message_and_context_limits() {
                let key = nist_key();
                let vk = key.verifying_key();
                // Empty message, empty context: valid.
                let sig = key.sign_deterministic(b"", b"").unwrap();
                assert!(vk.verify_with_context(b"", b"", &sig));
                // A 255-byte context is the maximum; 256 is refused when signing and
                // never verifies.
                let ctx255 = [7u8; 255];
                let sig = key.sign_deterministic(b"m", &ctx255).unwrap();
                assert!(vk.verify_with_context(b"m", &ctx255, &sig));
                let ctx256 = [7u8; 256];
                assert!(key.sign_deterministic(b"m", &ctx256).is_err());
                assert!(
                    key.sign_randomized(b"m", &ctx256, &mut Fixed(Some([1; 32])))
                        .is_err()
                );
                assert!(!vk.verify_with_context(b"m", &ctx256, &sig));
            }

            #[test]
            fn message_and_context_are_bound() {
                let key = nist_key();
                let sig = key
                    .sign_deterministic(b"update", b"strokepack/pack/v1")
                    .unwrap();
                let raw = sig.encode().to_vec();
                assert!(accepts(&key, b"update", b"strokepack/pack/v1", &raw));
                assert!(!accepts(&key, b"updatE", b"strokepack/pack/v1", &raw));
                assert!(!accepts(&key, b"update", b"strokepack/manifest/v1", &raw));
                assert!(!accepts(&key, b"update", b"", &raw));
                // The empty context and a missing context are the same thing in FIPS 204,
                // but a one-byte zero context is not.
                let empty = key.sign_deterministic(b"m", b"").unwrap().encode().to_vec();
                assert!(!accepts(&key, b"m", &[0], &empty));
                // Another key never verifies it.
                let other = ExpandedSigningKey::<$P>::from_seed(&B32::from([9u8; 32]));
                assert!(!accepts(&other, b"update", b"strokepack/pack/v1", &raw));
            }

            #[test]
            fn wrong_lengths_and_zero_bytes_are_refused() {
                let key = nist_key();
                let raw = key.sign_deterministic(b"m", b"").unwrap().encode().to_vec();
                for len in [0, 1, raw.len() - 1, raw.len() + 1] {
                    let mut s = raw.clone();
                    s.resize(len, 0);
                    assert!(
                        EncodedSignature::<$P>::try_from(s.as_slice()).is_err(),
                        "{len}"
                    );
                }
                assert!(
                    !accepts(&key, b"m", b"", &vec![0u8; raw.len()]),
                    "all-zero signature"
                );
                assert!(
                    !accepts(&key, b"m", b"", &vec![0xffu8; raw.len()]),
                    "all-ones signature"
                );
                let pk = key.verifying_key().encode().to_vec();
                for len in [0, 1, pk.len() - 1, pk.len() + 1] {
                    let mut k = pk.clone();
                    k.resize(len, 0);
                    assert!(
                        EncodedVerifyingKey::<$P>::try_from(k.as_slice()).is_err(),
                        "{len}"
                    );
                }
            }

            #[test]
            fn every_part_of_a_signature_matters() {
                let key = nist_key();
                let raw = key
                    .sign_deterministic(b"m", b"c")
                    .unwrap()
                    .encode()
                    .to_vec();
                // First and last byte of c̃, of z, and of the hint section.
                for i in [0, C_TILDE - 1, C_TILDE, HINT - 1, HINT, raw.len() - 1] {
                    let mut s = raw.clone();
                    s[i] ^= 0x01;
                    assert!(!accepts(&key, b"m", b"c", &s), "byte {i} flipped");
                }
            }

            /// CVE-2026-24850: verifiers accepted repeated hint indices. Every malformed
            /// hint encoding FIPS 204 (HintBitUnpack) rejects must be rejected.
            #[test]
            fn malformed_hints_are_refused() {
                let key = nist_key();
                let (msg, raw) = signature_with_hints(&key);
                assert!(accepts(&key, &msg, b"ctx", &raw));
                let counts: Vec<usize> = raw[HINT + OMEGA..].iter().map(|&c| c as usize).collect();
                let row = (0..K)
                    .find(|&i| counts[i] >= if i == 0 { 0 } else { counts[i - 1] } + 2)
                    .unwrap();
                let start = if row == 0 { 0 } else { counts[row - 1] };

                // A repeated index within a row (the CVE).
                let mut dup = raw.clone();
                dup[HINT + start + 1] = dup[HINT + start];
                assert!(!accepts(&key, &msg, b"ctx", &dup), "repeated hint index");
                // Indices out of order within a row.
                let mut swap = raw.clone();
                swap.swap(HINT + start, HINT + start + 1);
                assert!(
                    !accepts(&key, &msg, b"ctx", &swap),
                    "descending hint indices"
                );
                // A count beyond ω.
                let mut over = raw.clone();
                over[HINT + OMEGA + K - 1] = (OMEGA + 1) as u8;
                assert!(
                    !accepts(&key, &msg, b"ctx", &over),
                    "hint count above omega"
                );
                // Counts that go down.
                if counts[K - 1] > 0 {
                    let mut down = raw.clone();
                    down[HINT + OMEGA + K - 1] = (counts[K - 1] - 1) as u8;
                    down[HINT + OMEGA + K - 2] = counts[K - 1] as u8;
                    assert!(
                        !accepts(&key, &msg, b"ctx", &down),
                        "decreasing hint counts"
                    );
                }
                // A non-zero byte in the padding after the last index (malleability).
                let mut pad = raw.clone();
                pad[HINT + counts[K - 1]] = 1;
                assert!(!accepts(&key, &msg, b"ctx", &pad), "non-zero hint padding");
            }

            /// z must stay below γ1 − β; the encoding can hold γ1 itself (all-zero bits),
            /// which must fail.
            #[test]
            fn z_at_the_bound_is_refused() {
                let key = nist_key();
                let raw = key.sign_deterministic(b"m", b"").unwrap().encode().to_vec();
                let mut s = raw.clone();
                // The first coefficient of z: bits 0-19 from byte 48 (little-endian).
                s[C_TILDE] = 0;
                s[C_TILDE + 1] = 0;
                s[C_TILDE + 2] &= 0xf0;
                assert_ne!(s, raw, "z0 was not already gamma1");
                assert!(!accepts(&key, b"m", b"", &s));
            }
        }
    };
}

kat_tests!(
    ml_dsa_65,
    MlDsa65,
    "ML-DSA-65",
    "../tests/vectors/nist-acvp-ml-dsa-65.txt",
    crate::signing::ML_DSA_PUBLIC_BYTES,
    crate::signing::ML_DSA_SIG_BYTES,
    48,
    5,
    55,
    6
);
kat_tests!(
    ml_dsa_87,
    MlDsa87,
    "ML-DSA-87",
    "../tests/vectors/nist-acvp-ml-dsa-87.txt",
    crate::signing::ML_DSA_87_PUBLIC_BYTES,
    crate::signing::ML_DSA_87_SIG_BYTES,
    64,
    7,
    75,
    8
);
