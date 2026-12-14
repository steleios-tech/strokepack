//! Merkle manifests: each device downloads only its own entry.
//!
//! A list manifest (`manifest.rs`) carries every entry, so a fleet device
//! that installs one pack still downloads all of them (10 KiB for 100). A
//! Merkle manifest signs only the root of a hash tree over the entries; each
//! device gets a small proof file with the signed root, its own entry and
//! the sibling hashes on the way to the root (⌈log2 n⌉ hashes).
//!
//! ```text
//! root  = "SPR" | version | flags | manifest version u64 | expires u64
//!       | count u16 | Merkle root                (55, 71 or 87 bytes, signed)
//! proof = "SPP" | version | root | signature | index u16 | entry
//!       | depth u8 | depth × sibling hash
//! entry = name length u8 | name | release u64 | hash of the pack
//! ```
//!
//! The version is the hash suite (see `hash`): 1 = SHA-256 (32-byte
//! hashes), 2 = SHA-384 (48), 3 = SHA-512 (64); the proof and its root
//! block carry the same one, and every hash in them is of that suite.
//!
//! The tree is RFC 6962's (Certificate Transparency): leaf = H(0x00 ‖
//! entry), node = H(0x01 ‖ left ‖ right), and a tree of n > 1 leaves
//! splits at k, the largest power of two below n. The prefixes keep a leaf
//! from passing as a node. Siblings are listed from the leaf up.
//!
//! The signature (its own ML-DSA context `strokepack/merkle-root/v1`; the
//! "SPR" magic separates it from packs and list manifests for Ed25519) is
//! checked before anything after it is read. The proof must then rebuild the
//! signed root exactly, with exactly as many siblings as the leaf's depth;
//! the entry is checked like a list manifest's, and the same expiry,
//! lifetime and version rules apply (`manifest::check_policy`).
//! formal/Formal/Merkle.lean proves the proof check sound and canonical.

use crate::error::PackError;
pub use crate::hash::Hash;
use crate::hash::{HashSuite, MAX_HASH_BYTES};
use crate::manifest::{
    self, Clock, Entry, MAX_ENTRIES, MAX_ENTRY_FIXED_BYTES, MAX_NAME_BYTES, Manifest, Policy,
    Reader, Verified, scheme_flags, scheme_of_flags,
};
use crate::signing::{MAX_SIG_BYTES, Purpose, Scheme, SignKey, VerifyKey};

pub const ROOT_MAGIC: &[u8; 3] = b"SPR";
pub const PROOF_MAGIC: &[u8; 3] = b"SPP";
/// magic 3 + version 1 + flags 1 + manifest version 8 + expires 8 + count 2 + root.
pub fn root_bytes(suite: HashSuite) -> usize {
    23 + suite.bytes()
}
/// The largest `root_bytes` (SHA-512).
pub const MAX_ROOT_BYTES: usize = 23 + MAX_HASH_BYTES;
/// A tree of at most `MAX_ENTRIES` (1024) leaves is at most 10 levels deep.
pub const MAX_DEPTH: usize = 10;
pub const MAX_PROOF_BYTES: usize = 4
    + MAX_ROOT_BYTES
    + MAX_SIG_BYTES
    + 2
    + MAX_ENTRY_FIXED_BYTES
    + MAX_NAME_BYTES
    + 1
    + MAX_DEPTH * MAX_HASH_BYTES;

/// A pack name and its proof file bytes.
pub type NamedProof = (String, Vec<u8>);

/// H(0x00 ‖ entry), with the suite of the entry's pack hash.
pub fn leaf_hash(e: &Entry) -> Hash {
    let mut bytes = vec![0x00];
    e.encode_into(&mut bytes);
    e.hash.suite().digest(&bytes)
}

/// H(0x01 ‖ left ‖ right), with the children's suite. Every hash in one
/// tree is of one suite (a manifest never mixes them, and a proof's
/// siblings are read at its suite's length).
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    debug_assert_eq!(left.suite(), right.suite());
    left.suite()
        .digest_parts(&[&[0x01], left.as_bytes(), right.as_bytes()])
}

/// The largest power of two strictly below `n` (n ≥ 2).
pub fn split(n: usize) -> usize {
    debug_assert!(n >= 2);
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// RFC 6962 Merkle tree hash of a non-empty list of leaf hashes.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => unreachable!("a manifest has at least one entry"),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// The siblings from leaf `i` up to the root.
pub fn path(i: usize, leaves: &[Hash]) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    let (mut p, sibling) = if i < k {
        (path(i, &leaves[..k]), root(&leaves[k..]))
    } else {
        (path(i - k, &leaves[k..]), root(&leaves[..k]))
    };
    p.push(sibling);
    p
}

/// Rebuilds the root from leaf `x` at `i` of `n` and its siblings (leaf up);
/// `None` unless `i < n` and the path has exactly the right length.
pub fn verify_path(i: usize, n: usize, x: Hash, path: &[Hash]) -> Option<Hash> {
    match n {
        0 => None,
        1 => (i == 0 && path.is_empty()).then_some(x),
        _ => {
            let (sibling, rest) = path.split_last()?;
            let k = split(n);
            if i < k {
                verify_path(i, k, x, rest).map(|l| node_hash(&l, sibling))
            } else if i < n {
                verify_path(i - k, n - k, x, rest).map(|r| node_hash(sibling, &r))
            } else {
                None
            }
        }
    }
}

fn root_block(m: &Manifest, scheme: Scheme, root: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(root_bytes(m.suite()));
    out.extend_from_slice(ROOT_MAGIC);
    out.push(m.suite().version());
    out.push(scheme_flags(scheme));
    out.extend_from_slice(&m.version.to_be_bytes());
    out.extend_from_slice(&m.expires.to_be_bytes());
    out.extend_from_slice(&(m.entries.len() as u16).to_be_bytes());
    out.extend_from_slice(root.as_bytes());
    out
}

/// Signs the root once and returns, per entry (in name order), its name and
/// its proof file bytes. Also returns the root, for the build log.
pub fn build_proofs(m: &Manifest, key: &SignKey) -> Result<(Hash, Vec<NamedProof>), PackError> {
    let leaves: Vec<Hash> = m.entries.iter().map(leaf_hash).collect();
    let r = root(&leaves);
    let block = root_block(m, key.scheme(), &r);
    let signature = key.sign_for(&block, Purpose::MerkleRoot)?;
    let proofs = m
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let siblings = path(i, &leaves);
            let mut out = Vec::new();
            out.extend_from_slice(PROOF_MAGIC);
            out.push(m.suite().version());
            out.extend_from_slice(&block);
            out.extend_from_slice(&signature);
            out.extend_from_slice(&(i as u16).to_be_bytes());
            e.encode_into(&mut out);
            out.push(siblings.len() as u8);
            for s in &siblings {
                out.extend_from_slice(s.as_bytes());
            }
            (e.name.clone(), out)
        })
        .collect();
    Ok((r, proofs))
}

pub fn is_proof(bytes: &[u8]) -> bool {
    bytes.starts_with(PROOF_MAGIC)
}

/// Checks a proof file (decoded bytes) the way a device must: size, header,
/// the root's signature (no downgrade) before anything else, then a strict
/// parse, the path rebuilding the signed root, the entry's own rules, and
/// expiry, lifetime and minimum version. The result lists the one entry.
pub fn verify_proof(
    bytes: &[u8],
    key: &VerifyKey,
    policy: Policy,
    clock: &dyn Clock,
) -> Result<Verified, PackError> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(PackError::TooLarge(MAX_PROOF_BYTES));
    }
    if bytes.len() < 4 || !is_proof(bytes) {
        return Err(PackError::Format("not a strokepack manifest proof".into()));
    }
    let suite = HashSuite::of_version(bytes[3])
        .ok_or_else(|| PackError::Format(format!("unknown manifest proof version {}", bytes[3])))?;
    // Before the signature or anything else: a weaker suite is refused.
    suite.at_least(policy.min_suite, "manifest")?;
    let root_len = root_bytes(suite);
    if bytes.len() < 4 + root_len {
        return Err(PackError::Format("not a strokepack manifest proof".into()));
    }
    let block = &bytes[4..4 + root_len];
    if &block[..3] != ROOT_MAGIC || block[3] != bytes[3] {
        return Err(PackError::Format("not a strokepack manifest root".into()));
    }
    let scheme = scheme_of_flags(block[4])?;
    let sig_end = 4 + root_len + scheme.signature_bytes();
    if bytes.len() < sig_end {
        return Err(PackError::Signature(
            "truncated manifest root signature".into(),
        ));
    }
    // Signature first: nothing after the root is read until it verifies.
    key.verify_for(
        block,
        &bytes[4 + root_len..sig_end],
        scheme,
        Purpose::MerkleRoot,
    )?;

    let mut r = Reader {
        bytes: block,
        at: 5,
    };
    let version = r.u64()?;
    let expires = r.u64()?;
    let count = r.u16()? as usize;
    let signed_root = Hash::from_slice(r.take(suite.bytes())?);
    if count == 0 || count > MAX_ENTRIES {
        return Err(PackError::Format(format!(
            "a manifest lists 1 to {MAX_ENTRIES} packs"
        )));
    }

    let mut r = Reader { bytes, at: sig_end };
    let index = r.u16()? as usize;
    let entry = r.entry(suite)?;
    let depth = r.u8()? as usize;
    if depth > MAX_DEPTH {
        return Err(PackError::Format("manifest proof is too deep".into()));
    }
    let mut siblings = Vec::with_capacity(depth);
    for _ in 0..depth {
        siblings.push(Hash::from_slice(r.take(suite.bytes())?));
    }
    if r.at != bytes.len() {
        return Err(PackError::Format("trailing bytes after the proof".into()));
    }
    if index >= count {
        return Err(PackError::Format("entry index beyond the manifest".into()));
    }
    if verify_path(index, count, leaf_hash(&entry), &siblings) != Some(signed_root) {
        return Err(PackError::Signature(
            "the entry is not in the signed manifest".into(),
        ));
    }
    // Version, expiry, name and release rules, as for a list manifest.
    manifest::validate(version, expires, std::slice::from_ref(&entry))?;
    let one = Manifest {
        version,
        expires,
        entries: vec![entry],
    };
    manifest::check_policy(&one, policy, clock)?;
    Ok(Verified {
        manifest: one,
        scheme,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These tests build SHA-256 files (byte layouts written before SHA-384
    /// became the base), so they accept SHA-256 explicitly.
    fn legacy() -> Policy {
        Policy {
            min_suite: HashSuite::Sha256,
            ..Policy::default()
        }
    }
    use crate::manifest::MIN_PLAUSIBLE_UNIX;
    use crate::signing::HYBRID_SIG_BYTES;

    const NOW: u64 = MIN_PLAUSIBLE_UNIX + 1_000_000;

    struct Fixed(u64);
    impl Clock for Fixed {
        fn now_unix(&self) -> Result<u64, PackError> {
            Ok(self.0)
        }
    }

    const ROOT_BYTES: usize = 55;

    fn entry(i: usize) -> Entry {
        suite_entry(HashSuite::Sha256, i)
    }

    fn suite_entry(suite: HashSuite, i: usize) -> Entry {
        let mut hash = [0u8; MAX_HASH_BYTES];
        hash[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        Entry {
            name: format!("dev/{i:04}"),
            release: i as u64 + 1,
            hash: Hash::from_slice(&hash[..suite.bytes()]),
        }
    }

    fn manifest(n: usize) -> Manifest {
        suite_manifest(HashSuite::Sha256, n)
    }

    fn suite_manifest(suite: HashSuite, n: usize) -> Manifest {
        let entries = (0..n).map(|i| suite_entry(suite, i)).collect();
        Manifest::build(5, NOW + 3600, entries).unwrap()
    }

    fn with_min(min: HashSuite) -> Policy {
        Policy {
            min_suite: min,
            ..Policy::default()
        }
    }

    fn keys(scheme: Scheme) -> (SignKey, VerifyKey) {
        let k = SignKey::generate(scheme).unwrap();
        let v = k.verify_key();
        (k, v)
    }

    fn check(bytes: &[u8], v: &VerifyKey) -> Result<Verified, PackError> {
        verify_proof(bytes, v, legacy(), &Fixed(NOW))
    }

    #[test]
    fn split_is_the_largest_power_of_two_below() {
        for (n, k) in [
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 4),
            (8, 4),
            (9, 8),
            (1024, 512),
            (1025, 1024),
        ] {
            assert_eq!(split(n), k, "n = {n}");
        }
    }

    #[test]
    fn rfc6962_shapes() {
        // Hand-built trees for 1, 2, 3 and 5 leaves.
        let l: Vec<Hash> = (0..5u8).map(|i| Hash::from_slice(&[i; 32])).collect();
        assert_eq!(root(&l[..1]), l[0]);
        assert_eq!(root(&l[..2]), node_hash(&l[0], &l[1]));
        assert_eq!(root(&l[..3]), node_hash(&node_hash(&l[0], &l[1]), &l[2]));
        let four = node_hash(&node_hash(&l[0], &l[1]), &node_hash(&l[2], &l[3]));
        assert_eq!(root(&l), node_hash(&four, &l[4]));
        // The empty-input leaf hash (SHA-256 of 0x00) is RFC 6962's.
        assert_eq!(
            manifest::hex(HashSuite::Sha256.digest(&[0x00]).as_bytes()),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
        // node = H(0x01 ‖ left ‖ right), in the children's suite
        for suite in HashSuite::ALL {
            let (a, b) = (suite.digest(b"a"), suite.digest(b"b"));
            let want = suite.digest(&[&[1u8][..], a.as_bytes(), b.as_bytes()].concat());
            assert_eq!(node_hash(&a, &b), want);
            assert_eq!(node_hash(&a, &b).suite(), suite);
        }
    }

    #[test]
    fn every_path_rebuilds_the_root_and_is_minimal() {
        for n in 1..=70 {
            let leaves: Vec<Hash> = (0..n).map(|i| leaf_hash(&entry(i))).collect();
            let r = root(&leaves);
            for i in 0..n {
                let p = path(i, &leaves);
                assert!(p.len() <= MAX_DEPTH);
                assert_eq!(verify_path(i, n, leaves[i], &p), Some(r), "n {n} i {i}");
                // Another leaf, a shorter or longer path, or another index fails.
                let other = leaves[(i + 1) % n];
                if n > 1 {
                    assert_ne!(verify_path(i, n, other, &p), Some(r));
                    assert_eq!(verify_path(i, n, leaves[i], &p[..p.len() - 1]), None);
                }
                let mut long = p.clone();
                long.push(r);
                assert_ne!(verify_path(i, n, leaves[i], &long), Some(r));
                assert_eq!(verify_path(n, n, leaves[i], &p), None);
            }
        }
        // 1024 leaves: depth 10.
        let leaves: Vec<Hash> = (0..1024).map(|i| leaf_hash(&entry(i))).collect();
        assert_eq!(path(777, &leaves).len(), 10);
    }

    #[test]
    fn proofs_verify_for_every_entry_and_are_small() {
        let (k, v) = keys(Scheme::Hybrid);
        for n in [1, 2, 3, 7, 100] {
            let m = manifest(n);
            let (_, proofs) = build_proofs(&m, &k).unwrap();
            assert_eq!(proofs.len(), n);
            for (i, (name, bytes)) in proofs.iter().enumerate() {
                let got = check(bytes, &v).unwrap();
                assert_eq!(got.manifest.entries, vec![m.entries[i].clone()]);
                assert_eq!(&got.manifest.entries[0].name, name);
                assert_eq!((got.manifest.version, got.scheme), (5, Scheme::Hybrid));
                assert!(bytes.len() <= MAX_PROOF_BYTES);
            }
        }
        // 100 entries: root 55 + signature 3373 + entry and 7 siblings.
        let (_, proofs) = build_proofs(&manifest(100), &k).unwrap();
        assert!(proofs[0].1.len() < 3_800, "{}", proofs[0].1.len());
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let (_, proofs) = build_proofs(&manifest(5), &k).unwrap();
        let bytes = &proofs[3].1;
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(check(&bad, &v).is_err(), "byte {i}");
        }
        let mut long = bytes.clone();
        long.push(0);
        assert!(check(&long, &v).is_err());
        assert!(check(&bytes[..bytes.len() - 1], &v).is_err());
        assert!(check(b"", &v).is_err());
        assert!(check(&vec![0u8; MAX_PROOF_BYTES + 1], &v).is_err());
    }

    #[test]
    fn a_proof_for_one_tree_does_not_fit_another() {
        let (k, v) = keys(Scheme::Hybrid);
        let (_, a) = build_proofs(&manifest(4), &k).unwrap();
        let (_, b) = build_proofs(&manifest(5), &k).unwrap();
        // b's signed root with a's entry and path.
        let sig_end = 4 + ROOT_BYTES + HYBRID_SIG_BYTES;
        let mut mixed = b[1].1[..sig_end].to_vec();
        mixed.extend_from_slice(&a[1].1[sig_end..]);
        assert!(matches!(check(&mixed, &v), Err(PackError::Signature(_))));
        // Another entry's index with this entry's path.
        let mut wrong = a[1].1.clone();
        wrong[sig_end + 1] = 2;
        assert!(check(&wrong, &v).is_err());
    }

    #[test]
    fn no_downgrade_and_signatures_do_not_cross() {
        let (hk, hv) = keys(Scheme::Hybrid);
        let (ek, ev) = keys(Scheme::Ed25519);
        let m = manifest(3);
        let (_, ed) = build_proofs(&m, &ek).unwrap();
        assert!(matches!(check(&ed[0].1, &hv), Err(PackError::Signature(_))));
        assert!(check(&ed[0].1, &ev).is_ok(), "a legacy device accepts it");
        // A list-manifest or pack signature over the same bytes is no root signature.
        let (_, hp) = build_proofs(&m, &hk).unwrap();
        let block = &hp[0].1[4..4 + ROOT_BYTES];
        for purpose in [Purpose::Manifest, Purpose::Pack] {
            let sig = hk.sign_for(block, purpose).unwrap();
            let mut forged = hp[0].1.clone();
            forged[4 + ROOT_BYTES..4 + ROOT_BYTES + HYBRID_SIG_BYTES].copy_from_slice(&sig);
            assert!(check(&forged, &hv).is_err(), "{purpose:?}");
        }
    }

    #[test]
    fn expiry_lifetime_and_version_apply() {
        let (k, v) = keys(Scheme::Hybrid);
        let (_, p) = build_proofs(&manifest(2), &k).unwrap();
        let at = |t| verify_proof(&p[0].1, &v, legacy(), &Fixed(t));
        assert!(at(NOW).is_ok());
        assert!(matches!(at(NOW + 3600), Err(PackError::Expired(_))));
        assert!(matches!(at(0), Err(PackError::Expired(_))));
        let policy = Policy {
            min_version: 6,
            ..legacy()
        };
        let old = verify_proof(&p[0].1, &v, policy, &Fixed(NOW));
        assert!(matches!(old, Err(PackError::Rollback(_))));
        let long = Manifest::build(5, NOW + MAX_LIFETIME + 1, vec![entry(0)]).unwrap();
        let (_, lp) = build_proofs(&long, &k).unwrap();
        assert!(matches!(check(&lp[0].1, &v), Err(PackError::Expired(_))));
    }

    const MAX_LIFETIME: u64 = manifest::MAX_LIFETIME_SECS;

    #[test]
    fn authorize_works_on_the_one_entry() {
        let (k, v) = keys(Scheme::Hybrid);
        let (_, p) = build_proofs(&manifest(3), &k).unwrap();
        let got = check(&p[1].1, &v).unwrap();
        assert!(got.manifest.entry("dev/0001").is_some());
        assert!(
            got.manifest.entry("dev/0000").is_none(),
            "only its own entry"
        );
    }

    #[test]
    fn ml_dsa_87_roots_round_trip_and_levels_are_kept_apart() {
        let (k87, v87) = keys(Scheme::Hybrid87);
        let (k65, v65) = keys(Scheme::Hybrid);
        let m = manifest(5);
        let (_, p87) = build_proofs(&m, &k87).unwrap();
        let (_, p65) = build_proofs(&m, &k65).unwrap();
        for (i, (_, bytes)) in p87.iter().enumerate() {
            let got = check(bytes, &v87).unwrap();
            assert_eq!(got.scheme, Scheme::Hybrid87);
            assert_eq!(got.manifest.entries, vec![m.entries[i].clone()]);
            assert!(bytes.len() <= MAX_PROOF_BYTES);
        }
        assert_eq!(p87[0].1[4 + 4], 3, "root flags: hybrid + ML-DSA-87");
        assert!(check(&p87[0].1, &v65).is_err());
        assert!(check(&p65[0].1, &v87).is_err());
        let mut cleared = p87[0].1.clone();
        cleared[4 + 4] = 1;
        assert!(check(&cleared, &v87).is_err());
    }

    #[test]
    fn every_suite_builds_and_checks_proofs() {
        let (k, v) = keys(Scheme::Hybrid87);
        for suite in HashSuite::ALL {
            for n in [1, 2, 5, 33] {
                let m = suite_manifest(suite, n);
                let (r, proofs) = build_proofs(&m, &k).unwrap();
                assert_eq!(r.suite(), suite);
                for (i, (_, bytes)) in proofs.iter().enumerate() {
                    assert_eq!(bytes[3], suite.version(), "proof version");
                    assert_eq!(bytes[4 + 3], suite.version(), "root version");
                    let depth = path(i, &m.entries.iter().map(leaf_hash).collect::<Vec<_>>()).len();
                    let entry = 1 + m.entries[i].name.len() + 8 + suite.bytes();
                    assert_eq!(
                        bytes.len(),
                        4 + root_bytes(suite)
                            + Scheme::Hybrid87.signature_bytes()
                            + 2
                            + entry
                            + 1
                            + depth * suite.bytes()
                    );
                    assert!(bytes.len() <= MAX_PROOF_BYTES);
                    let got = verify_proof(bytes, &v, with_min(suite), &Fixed(NOW)).unwrap();
                    assert_eq!(got.manifest.entries, vec![m.entries[i].clone()]);
                    assert_eq!(got.manifest.suite(), suite);
                }
            }
        }
        assert_eq!(
            root_bytes(HashSuite::Sha256),
            ROOT_BYTES,
            "version 1 unchanged"
        );
        assert_eq!(root_bytes(HashSuite::Sha512), MAX_ROOT_BYTES);
    }

    #[test]
    fn a_minimum_suite_refuses_weaker_proofs() {
        let (k, v) = keys(Scheme::Hybrid);
        for made in HashSuite::ALL {
            let (_, p) = build_proofs(&suite_manifest(made, 3), &k).unwrap();
            for min in HashSuite::ALL {
                let r = verify_proof(&p[0].1, &v, with_min(min), &Fixed(NOW));
                if made >= min {
                    assert!(r.is_ok(), "{made:?} >= {min:?}");
                } else {
                    let e = r.unwrap_err().to_string();
                    assert!(e.contains("manifest uses"), "{e}");
                }
            }
        }
    }

    #[test]
    fn proof_and_root_versions_must_agree_and_are_signed() {
        let (k, v) = keys(Scheme::Hybrid);
        for made in HashSuite::ALL {
            let (_, p) = build_proofs(&suite_manifest(made, 4), &k).unwrap();
            let bytes = &p[2].1;
            for to in [0u8, 1, 2, 3, 4] {
                if to == made.version() {
                    continue;
                }
                let mut outer = bytes.clone();
                outer[3] = to;
                assert!(check(&outer, &v).is_err(), "{made:?} proof as {to}");
                let mut inner = bytes.clone();
                inner[4 + 3] = to;
                assert!(check(&inner, &v).is_err(), "{made:?} root as {to}");
                let mut both = bytes.clone();
                both[3] = to;
                both[4 + 3] = to;
                assert!(check(&both, &v).is_err(), "{made:?} both as {to}");
            }
        }
    }

    #[test]
    fn pure_ml_dsa_87_roots_round_trip_and_stay_apart() {
        let (kp, vp) = keys(Scheme::MlDsa87);
        let (k87, v87) = keys(Scheme::Hybrid87);
        let m = manifest(5);
        let (_, pp) = build_proofs(&m, &kp).unwrap();
        let (_, p87) = build_proofs(&m, &k87).unwrap();
        for (i, (_, bytes)) in pp.iter().enumerate() {
            let got = check(bytes, &vp).unwrap();
            assert_eq!(got.scheme, Scheme::MlDsa87);
            assert_eq!(got.manifest.entries, vec![m.entries[i].clone()]);
            assert!(bytes.len() <= MAX_PROOF_BYTES);
        }
        assert_eq!(pp[0].1[4 + 4], 2, "root flags: ML-DSA-87 alone");
        assert!(check(&pp[0].1, &v87).is_err());
        assert!(check(&p87[0].1, &vp).is_err());
        let mut set = pp[0].1.clone();
        set[4 + 4] = 3;
        assert!(check(&set, &vp).is_err() && check(&set, &v87).is_err());
    }
}
