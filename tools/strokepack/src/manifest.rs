//! Update manifests: one signature for a batch of packs.
//!
//! A hybrid signature is ~3.3 KB, which dwarfs a small (IoT-sized) pack. A
//! manifest lists the hash of each pack in a batch, and only the manifest
//! is signed. A device verifies the manifest once, then accepts a pack only
//! if its bytes hash to the entry listed under the name it is installing.
//! Covered packs need no signature of their own, so each costs 32 to 64
//! bytes of authentication instead of ~3.3 KB.
//!
//! ```text
//! bytes = "SPM" | version | flags | manifest version u64 BE
//!       | expires u64 BE (Unix seconds, UTC) | count u16 BE
//!       | count x entry | signature
//! entry = name length u8 | name | release u64 BE | hash of the pack
//! version: the hash suite (see `hash`): 1 = SHA-256 (32-byte hashes),
//!          2 = SHA-384 (48), 3 = SHA-512 (64). It is the suite of every
//!          pack listed: one manifest never mixes suites.
//! flags: bit 0 = hybrid signature (Ed25519 64 + ML-DSA-65 3309 bytes);
//!        without it, Ed25519 only. bit 1 (with bit 0) = the ML-DSA half
//!        is ML-DSA-87 (4627 bytes); bit 1 alone = ML-DSA-87 only, no
//!        Ed25519 part (4627 bytes). Other bits must be 0.
//! ```
//!
//! The signature covers every byte before it (header and flags included),
//! with its own ML-DSA context (`strokepack/manifest/v1`); the "SPM" magic
//! keeps an Ed25519 manifest signature from ever matching a pack ("SPK").
//! The pack hash is over the decoded pack bytes, header and release
//! included, so it does not change between text and packed strokes.
//!
//! Parsing is strict and canonical (fail closed): sizes are capped
//! (`MAX_ENTRIES`, `MAX_NAME_BYTES`, `MAX_MANIFEST_BYTES`); entries must be in
//! strictly ascending name order (so no duplicate names) and no hash may
//! appear twice; versions, expiry and releases start at 1; no byte may
//! follow the last entry. A device additionally refuses:
//!  - a manifest whose signature scheme differs from its hybrid verify
//!    key's (no downgrade; see `signing`);
//!  - a manifest whose hash suite is below its minimum (`Policy`);
//!  - a manifest older than its minimum manifest version (rollback);
//!  - an expired manifest, or any manifest when its clock is not set
//!    (freeze attack); the clock is injected (`Clock`) so tests can move it;
//!  - a pack whose name is not listed, whose hash differs from the entry
//!    (mix-and-match), whose header release differs from the entry, or
//!    whose release is below its minimum release (rollback).

use crate::error::PackError;
use crate::hash::{Hash, HashSuite, MAX_HASH_BYTES};
use crate::pack::Packer;
use crate::signing::{Purpose, Scheme, SignKey, VerifyKey};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAGIC: &[u8; 3] = b"SPM";
pub(crate) const HYBRID: u8 = 0b1;
/// With HYBRID: the ML-DSA half is ML-DSA-87.
pub(crate) const ML_DSA_87: u8 = 0b10;

/// The flags byte for `scheme` (manifests and Merkle roots).
pub(crate) fn scheme_flags(scheme: Scheme) -> u8 {
    match scheme {
        Scheme::Ed25519 => 0,
        Scheme::Hybrid => HYBRID,
        Scheme::Hybrid87 => HYBRID | ML_DSA_87,
        Scheme::MlDsa87 => ML_DSA_87,
    }
}

/// The reverse of `scheme_flags`: only the four bytes it writes are
/// accepted (modelled in `formal/Formal/Schemes.lean`, `manifestScheme`).
pub(crate) fn scheme_of_flags(flags: u8) -> Result<Scheme, PackError> {
    Scheme::ALL
        .into_iter()
        .find(|&s| scheme_flags(s) == flags)
        .ok_or_else(|| PackError::Format("unknown manifest flags".into()))
}
/// Most packs one manifest may list.
pub const MAX_ENTRIES: usize = 1024;
/// Longest pack name, in bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// magic 3 + version 1 + flags 1 + manifest version 8 + expires 8 + count 2.
const HEADER_BYTES: usize = 23;
/// name length 1 + release 8 + hash (plus the name itself).
pub(crate) fn entry_fixed_bytes(suite: HashSuite) -> usize {
    1 + 8 + suite.bytes()
}
/// The largest `entry_fixed_bytes`, for size caps.
pub(crate) const MAX_ENTRY_FIXED_BYTES: usize = 1 + 8 + MAX_HASH_BYTES;
/// Largest manifest accepted, signature included (~140 KiB).
pub const MAX_MANIFEST_BYTES: usize = HEADER_BYTES
    + MAX_ENTRIES * (MAX_ENTRY_FIXED_BYTES + MAX_NAME_BYTES)
    + crate::signing::MAX_SIG_BYTES;
/// Longest lifetime a manifest may have: a captured manifest can be
/// replayed (frozen) for at most this long. The build server won't sign a
/// longer one, and a device refuses one that expires further ahead than
/// this from its own clock, so a mis-signed "never expires" manifest fails
/// closed too.
pub const MAX_LIFETIME_SECS: u64 = 366 * 86_400;
/// 2026-01-01T00:00:00Z. A device clock reading earlier than this has not
/// been set (e.g. no RTC after power loss), so expiry can't be judged:
/// refuse rather than accept every manifest ever signed.
pub const MIN_PLAUSIBLE_UNIX: u64 = 1_767_225_600;

/// The time, in Unix seconds. Injected so tests can control it.
pub trait Clock {
    fn now_unix(&self) -> Result<u64, PackError>;
}

/// The device's own clock, as it reads.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> Result<u64, PackError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PackError::Expired("device clock is before 1970".into()))?
            .as_secs();
        // Raw: a device floor (see device.rs) may lift an unset clock, and
        // `verify` checks plausibility on the final time.
        Ok(now)
    }
}

fn plausible(now: u64) -> Result<u64, PackError> {
    if now < MIN_PLAUSIBLE_UNIX {
        return Err(PackError::Expired(
            "device clock is not set (reads before 2026-01-01): manifest expiry can't be checked"
                .into(),
        ));
    }
    Ok(now)
}

/// The hash of a pack's decoded bytes under `suite`: what a manifest entry
/// lists.
pub fn pack_hash(suite: HashSuite, pack: &[u8]) -> Hash {
    suite.digest(pack)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A pack name: 1-64 bytes of `A-Z a-z 0-9 . _ - /`, not starting with `/`
/// or `.`, with no `..` or `//`. Names are labels the device asks for, not
/// paths, but are kept path-safe anyway.
pub fn validate_name(name: &[u8]) -> Result<&str, PackError> {
    let bad = |why: &str| PackError::Format(format!("invalid pack name: {why}"));
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(bad("must be 1 to 64 bytes"));
    }
    if !name
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(c))
    {
        return Err(bad("only A-Z, a-z, 0-9, '.', '_', '-' and '/' are allowed"));
    }
    if name[0] == b'/' || name[0] == b'.' {
        return Err(bad("must not start with '/' or '.'"));
    }
    if name.windows(2).any(|w| w == b".." || w == b"//") {
        return Err(bad("must not contain '..' or '//'"));
    }
    Ok(std::str::from_utf8(name).expect("ASCII checked above"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub release: u64,
    /// The pack's hash, under the pack's own suite.
    pub hash: Hash,
}

impl Entry {
    /// `name length u8 | name | release u64 BE | hash`, as in a manifest
    /// and as hashed into a Merkle leaf.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&self.release.to_be_bytes());
        out.extend_from_slice(self.hash.as_bytes());
    }

    /// The entry for a pack (decoded bytes): its hash under the pack's own
    /// suite, and the release in its header, which must be set (pack it
    /// with --release).
    pub fn for_pack(name: &str, pack: &[u8]) -> Result<Entry, PackError> {
        validate_name(name.as_bytes())?;
        let suite = Packer::suite_of(pack)
            .ok_or_else(|| PackError::Format(format!("{name}: not a stroke pack")))?;
        let release = Packer::release_of(pack);
        if release == 0 {
            return Err(PackError::Format(format!(
                "{name}: pack has no release number (pack it with --release)"
            )));
        }
        Ok(Entry {
            name: name.to_string(),
            release,
            hash: pack_hash(suite, pack),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: u64,
    pub expires: u64,
    /// Strictly ascending by name.
    pub entries: Vec<Entry>,
}

/// The same rules for building and parsing, so a build server can never
/// sign a manifest a device would refuse.
pub(crate) fn validate(version: u64, expires: u64, entries: &[Entry]) -> Result<(), PackError> {
    if version == 0 {
        return Err(PackError::Format("manifest version 0 is reserved".into()));
    }
    if expires == 0 {
        return Err(PackError::Format("manifest has no expiry".into()));
    }
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(PackError::Format(format!(
            "a manifest lists 1 to {MAX_ENTRIES} packs"
        )));
    }
    let suite = entries[0].hash.suite();
    let mut hashes = HashSet::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        validate_name(e.name.as_bytes())?;
        if e.hash.suite() != suite {
            return Err(PackError::Format(format!(
                "{}: packed with {}, but the manifest's first pack with {} \
                 (one manifest lists packs of one hash suite)",
                e.name,
                e.hash.suite().name(),
                suite.name()
            )));
        }
        if e.release == 0 {
            return Err(PackError::Format(format!("{}: release 0", e.name)));
        }
        if i > 0 && entries[i - 1].name.as_bytes() >= e.name.as_bytes() {
            return Err(PackError::Format(
                "manifest entries must be in strictly ascending name order (no duplicates)".into(),
            ));
        }
        if !hashes.insert(e.hash) {
            return Err(PackError::Format(
                "the same pack is listed twice in the manifest".into(),
            ));
        }
    }
    Ok(())
}

impl Manifest {
    /// A new manifest; entries are sorted by name. Duplicate names or packs,
    /// zero versions/releases, bad names and wrong counts are refused.
    pub fn build(version: u64, expires: u64, mut entries: Vec<Entry>) -> Result<Self, PackError> {
        entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        validate(version, expires, &entries)?;
        Ok(Manifest {
            version,
            expires,
            entries,
        })
    }

    /// The hash suite of every pack listed (a manifest lists at least one).
    pub fn suite(&self) -> HashSuite {
        self.entries[0].hash.suite()
    }

    /// The signed part: header and entries.
    fn body(&self, scheme: Scheme) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER_BYTES + self.entries.len() * (entry_fixed_bytes(self.suite()) + MAX_NAME_BYTES),
        );
        out.extend_from_slice(MAGIC);
        out.push(self.suite().version());
        out.push(scheme_flags(scheme));
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for e in &self.entries {
            e.encode_into(&mut out);
        }
        out
    }

    /// The manifest bytes, signed with `key` (its scheme sets the flag).
    pub fn to_signed_bytes(&self, key: &SignKey) -> Result<Vec<u8>, PackError> {
        let mut bytes = self.body(key.scheme());
        let signature = key.sign_for(&bytes, Purpose::Manifest)?;
        bytes.extend_from_slice(&signature);
        Ok(bytes)
    }

    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries
            .binary_search_by(|e| e.name.as_bytes().cmp(name.as_bytes()))
            .ok()
            .map(|i| &self.entries[i])
    }
}

/// What a device demands of a manifest beyond a valid signature.
#[derive(Clone, Copy, Debug, Default)]
pub struct Policy {
    /// Refuse manifests with a lower version (rollback); 0 = no minimum.
    pub min_version: u64,
    /// Refuse manifests (and so the packs they cover) of a weaker suite.
    pub min_suite: HashSuite,
}

/// A manifest whose signature, structure, expiry and version all passed.
#[derive(Debug)]
pub struct Verified {
    pub manifest: Manifest,
    pub scheme: Scheme,
}

/// Reads big-endian fields; running out is a format error.
pub(crate) struct Reader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], PackError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| PackError::Format("truncated manifest".into()))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, PackError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, PackError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, PackError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }

    /// One entry with a `suite` hash (name checked; release and order are
    /// checked by `validate`).
    pub(crate) fn entry(&mut self, suite: HashSuite) -> Result<Entry, PackError> {
        let len = self.u8()? as usize;
        let name = validate_name(self.take(len)?)?.to_string();
        let release = self.u64()?;
        let hash = Hash::from_slice(self.take(suite.bytes())?);
        Ok(Entry {
            name,
            release,
            hash,
        })
    }
}

/// Parses the signed part (header + entries) strictly: exactly `count`
/// entries with `suite` hashes and not one byte more.
fn parse_body(message: &[u8], suite: HashSuite) -> Result<Manifest, PackError> {
    let mut r = Reader {
        bytes: message,
        at: 5, // past magic, version and flags (checked by `verify`)
    };
    let version = r.u64()?;
    let expires = r.u64()?;
    let count = r.u16()? as usize;
    if count == 0 || count > MAX_ENTRIES {
        return Err(PackError::Format(format!(
            "a manifest lists 1 to {MAX_ENTRIES} packs"
        )));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(r.entry(suite)?);
    }
    if r.at != message.len() {
        return Err(PackError::Format(
            "trailing bytes after the last entry".into(),
        ));
    }
    validate(version, expires, &entries)?;
    Ok(Manifest {
        version,
        expires,
        entries,
    })
}

/// Checks a manifest (decoded bytes) the way a device must: size, header,
/// hash suite (below the policy's minimum: refused before any other work),
/// signature (no downgrade: a hybrid key refuses an Ed25519-only manifest),
/// strict structure, expiry against `clock`, then the minimum version.
pub fn verify(
    bytes: &[u8],
    key: &VerifyKey,
    policy: Policy,
    clock: &dyn Clock,
) -> Result<Verified, PackError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(PackError::TooLarge(MAX_MANIFEST_BYTES));
    }
    if bytes.len() < HEADER_BYTES || &bytes[..3] != MAGIC {
        return Err(PackError::Format("not a strokepack manifest".into()));
    }
    let suite = HashSuite::of_version(bytes[3]).ok_or_else(|| {
        PackError::Format(format!("unknown manifest format version {}", bytes[3]))
    })?;
    suite.at_least(policy.min_suite, "manifest")?;
    let scheme = scheme_of_flags(bytes[4])?;
    let sig_bytes = scheme.signature_bytes();
    if bytes.len() < HEADER_BYTES + sig_bytes {
        return Err(PackError::Signature("truncated manifest signature".into()));
    }
    // Signature first: nothing unsigned is interpreted beyond the header.
    let (message, signature) = bytes.split_at(bytes.len() - sig_bytes);
    key.verify_for(message, signature, scheme, Purpose::Manifest)?;
    let manifest = parse_body(message, suite)?;
    check_policy(&manifest, policy, clock)?;
    Ok(Verified { manifest, scheme })
}

/// What every signed manifest form must also pass: expiry and lifetime
/// against the device's time, then the minimum version.
pub(crate) fn check_policy(
    manifest: &Manifest,
    policy: Policy,
    clock: &dyn Clock,
) -> Result<(), PackError> {
    manifest.suite().at_least(policy.min_suite, "manifest")?;
    let now = plausible(clock.now_unix()?)?;
    if now >= manifest.expires {
        return Err(PackError::Expired(format!(
            "manifest expired at {} (Unix seconds); now {now}",
            manifest.expires
        )));
    }
    if manifest.expires - now > MAX_LIFETIME_SECS {
        return Err(PackError::Expired(format!(
            "manifest expires at {} (Unix seconds), more than {MAX_LIFETIME_SECS} s after now {now}",
            manifest.expires
        )));
    }
    if manifest.version < policy.min_version {
        return Err(PackError::Rollback(format!(
            "manifest version {} is older than {}",
            manifest.version, policy.min_version
        )));
    }
    Ok(())
}

impl Verified {
    /// Accepts `pack` (decoded bytes) for `name` only if the manifest lists
    /// that name with exactly this pack's hash and release, and the release
    /// is at least `min_release`.
    pub fn authorize(
        &self,
        name: &str,
        pack: &[u8],
        min_release: u64,
    ) -> Result<&Entry, PackError> {
        validate_name(name.as_bytes())?;
        let entry = self.manifest.entry(name).ok_or_else(|| {
            PackError::Signature(format!("the manifest lists no pack named {name}"))
        })?;
        // The pack must be of the manifest's suite (implied by the hash,
        // which covers the pack's version byte; checked first for a clear
        // message), then hash to the entry.
        if Packer::suite_of(pack) != Some(entry.hash.suite()) {
            return Err(PackError::Signature(format!(
                "pack {name} is not of the manifest's hash suite ({})",
                entry.hash.suite().name()
            )));
        }
        if pack_hash(entry.hash.suite(), pack) != entry.hash {
            return Err(PackError::Signature(format!(
                "pack does not match the manifest entry for {name}"
            )));
        }
        // Implied by the hash (the release is in the hashed header); checked
        // again so a mis-built manifest can't slip a release through.
        if Packer::release_of(pack) != entry.release {
            return Err(PackError::Signature(format!(
                "pack release differs from the manifest entry for {name}"
            )));
        }
        if entry.release < min_release {
            return Err(PackError::Rollback(format!(
                "release {} is older than {min_release}",
                entry.release
            )));
        }
        Ok(entry)
    }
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

    const NOW: u64 = MIN_PLAUSIBLE_UNIX + 1_000_000;

    struct Fixed(u64);
    impl Clock for Fixed {
        fn now_unix(&self) -> Result<u64, PackError> {
            Ok(self.0)
        }
    }

    fn keys(scheme: Scheme) -> (SignKey, VerifyKey) {
        let k = SignKey::generate(scheme).unwrap();
        let v = k.verify_key();
        (k, v)
    }

    /// A minimal pack header with a release, then some payload.
    fn pack(release: u64, payload: &[u8]) -> Vec<u8> {
        suite_pack(HashSuite::Sha256, release, payload)
    }

    /// The same, as a pack of `suite` (its version byte).
    fn suite_pack(suite: HashSuite, release: u64, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![b'S', b'P', b'K', suite.version(), 0x10]; // RELEASED
        p.extend_from_slice(&release.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn suite_manifest(suite: HashSuite) -> (Manifest, Vec<u8>) {
        let a = suite_pack(suite, 4, b"cfg");
        let m = Manifest::build(2, NOW + 60, vec![Entry::for_pack("a", &a).unwrap()]).unwrap();
        (m, a)
    }

    fn with_min(min: HashSuite) -> Policy {
        Policy {
            min_suite: min,
            ..Policy::default()
        }
    }

    fn sample() -> (Manifest, Vec<u8>, Vec<u8>) {
        let a = pack(7, b"config a");
        let b = pack(3, b"config b");
        let m = Manifest::build(
            5,
            NOW + 3600,
            vec![
                Entry::for_pack("sensor/b.env", &b).unwrap(),
                Entry::for_pack("sensor/a.env", &a).unwrap(),
            ],
        )
        .unwrap();
        (m, a, b)
    }

    /// Signs arbitrary body bytes as a manifest: for crafting malformed but
    /// validly signed manifests, so the parser is tested on its own.
    fn sign_raw(key: &SignKey, body: &[u8]) -> Vec<u8> {
        let mut out = body.to_vec();
        out.extend_from_slice(&key.sign_for(body, Purpose::Manifest).unwrap());
        out
    }

    fn ok(bytes: &[u8], v: &VerifyKey) -> Result<Verified, PackError> {
        verify(bytes, v, legacy(), &Fixed(NOW))
    }

    #[test]
    fn layout_and_round_trip_every_scheme() {
        for s in Scheme::ALL {
            let (k, v) = keys(s);
            let (m, a, b) = sample();
            let bytes = m.to_signed_bytes(&k).unwrap();
            let names: usize = m.entries.iter().map(|e| e.name.len()).sum();
            assert_eq!(
                bytes.len(),
                HEADER_BYTES
                    + 2 * entry_fixed_bytes(HashSuite::Sha256)
                    + names
                    + s.signature_bytes()
            );
            assert_eq!(&bytes[..5], &[b'S', b'P', b'M', 1, scheme_flags(s)]);
            let got = ok(&bytes, &v).unwrap();
            assert_eq!(got.manifest, m);
            assert_eq!(got.scheme, s);
            assert_eq!(got.manifest.entries[0].name, "sensor/a.env", "sorted");
            assert_eq!(got.authorize("sensor/a.env", &a, 0).unwrap().release, 7);
            assert_eq!(got.authorize("sensor/b.env", &b, 3).unwrap().release, 3);
        }
    }

    #[test]
    fn tampered_manifest_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let bytes = sample().0.to_signed_bytes(&k).unwrap();
        assert!(ok(&bytes, &v).is_ok());
        for i in [5, 13, 21, 23, 30, 60, bytes.len() - 3000, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(
                matches!(ok(&bad, &v), Err(PackError::Signature(_))),
                "byte {i}"
            );
        }
        // Another key's manifest.
        let (other, _) = keys(Scheme::Hybrid);
        let theirs = sample().0.to_signed_bytes(&other).unwrap();
        assert!(matches!(ok(&theirs, &v), Err(PackError::Signature(_))));
    }

    #[test]
    fn tampered_pack_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let (m, a, _) = sample();
        let got = ok(&m.to_signed_bytes(&k).unwrap(), &v).unwrap();
        assert!(got.authorize("sensor/a.env", &a, 0).is_ok());
        for i in [0, 4, 8, a.len() - 1] {
            let mut bad = a.clone();
            bad[i] ^= 1;
            assert!(matches!(
                got.authorize("sensor/a.env", &bad, 0),
                Err(PackError::Signature(_))
            ));
        }
        let mut longer = a.clone();
        longer.push(0);
        assert!(got.authorize("sensor/a.env", &longer, 0).is_err());
        assert!(got.authorize("sensor/a.env", &a[..a.len() - 1], 0).is_err());
    }

    #[test]
    fn unlisted_pack_and_wrong_name_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let (m, a, b) = sample();
        let got = ok(&m.to_signed_bytes(&k).unwrap(), &v).unwrap();
        let other = pack(7, b"never listed");
        assert!(matches!(
            got.authorize("sensor/a.env", &other, 0),
            Err(PackError::Signature(_))
        ));
        // Listed, but under another name (mix and match).
        assert!(got.authorize("sensor/b.env", &a, 0).is_err());
        assert!(got.authorize("sensor/a.env", &b, 0).is_err());
        assert!(got.authorize("sensor/c.env", &a, 0).is_err());
        assert!(got.authorize("../a.env", &a, 0).is_err());
    }

    #[test]
    fn wrong_release_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let (_, a, _) = sample();
        // A pack whose header says release 8, listed (wrongly) as release 7
        // with its true hash: refused on the release check.
        let a8 = pack(8, b"config a");
        let mut e = Entry::for_pack("sensor/a.env", &a8).unwrap();
        e.release = 7;
        let m = Manifest::build(1, NOW + 60, vec![e]).unwrap();
        let got = ok(&m.to_signed_bytes(&k).unwrap(), &v).unwrap();
        let err = got.authorize("sensor/a.env", &a8, 0).unwrap_err();
        assert!(err.to_string().contains("release differs"), "{err}");
        // The release-7 pack itself has a different hash: refused too.
        assert!(got.authorize("sensor/a.env", &a, 0).is_err());
        // Below the device's minimum release: rollback.
        let (m, a, _) = sample();
        let got = ok(&m.to_signed_bytes(&k).unwrap(), &v).unwrap();
        assert!(got.authorize("sensor/a.env", &a, 7).is_ok());
        assert!(matches!(
            got.authorize("sensor/a.env", &a, 8),
            Err(PackError::Rollback(_))
        ));
        // A pack with no release can't be listed.
        assert!(Entry::for_pack("x", b"SPK\x01\x00body").is_err());
        assert!(Entry::for_pack("x", b"not a pack").is_err());
    }

    #[test]
    fn expiry_checked_against_the_clock() {
        let (k, v) = keys(Scheme::Hybrid);
        let bytes = sample().0.to_signed_bytes(&k).unwrap();
        let at = |t: u64| verify(&bytes, &v, legacy(), &Fixed(t));
        assert!(at(NOW).is_ok());
        assert!(at(NOW + 3599).is_ok(), "last valid second");
        assert!(matches!(at(NOW + 3600), Err(PackError::Expired(_))));
        assert!(matches!(at(u64::MAX), Err(PackError::Expired(_))));
        // A clock that was never set can't vouch for expiry.
        assert!(matches!(at(0), Err(PackError::Expired(_))));
        assert!(matches!(
            at(MIN_PLAUSIBLE_UNIX - 1),
            Err(PackError::Expired(_))
        ));
        assert!(SystemClock.now_unix().unwrap() >= MIN_PLAUSIBLE_UNIX);
    }

    #[test]
    fn device_refuses_lifetimes_beyond_the_maximum() {
        let (k, v) = keys(Scheme::Hybrid);
        let entries = sample().0.entries;
        let signed = |expires: u64| {
            Manifest::build(5, expires, entries.clone())
                .unwrap()
                .to_signed_bytes(&k)
                .unwrap()
        };
        let at_now = |bytes: &[u8]| verify(bytes, &v, legacy(), &Fixed(NOW));
        assert!(
            at_now(&signed(NOW + MAX_LIFETIME_SECS)).is_ok(),
            "longest allowed"
        );
        assert!(matches!(
            at_now(&signed(NOW + MAX_LIFETIME_SECS + 1)),
            Err(PackError::Expired(_))
        ));
        assert!(matches!(
            at_now(&signed(u64::MAX)),
            Err(PackError::Expired(_))
        ));
    }

    #[test]
    fn older_manifest_version_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let bytes = sample().0.to_signed_bytes(&k).unwrap(); // version 5
        let min = |n| {
            let policy = Policy {
                min_version: n,
                ..legacy()
            };
            verify(&bytes, &v, policy, &Fixed(NOW))
        };
        assert!(min(0).is_ok());
        assert!(min(5).is_ok());
        assert!(matches!(min(6), Err(PackError::Rollback(_))));
        assert!(Manifest::build(0, NOW, sample().0.entries).is_err());
    }

    #[test]
    fn ed25519_only_manifest_refused_by_hybrid_key() {
        let (hk, hv) = keys(Scheme::Hybrid);
        // Same Ed25519 key, Ed25519-only manifest: a downgrade, refused.
        let ed_only = SignKey::from_key_file(
            format!(
                "{}\n",
                hk.to_key_file()
                    .lines()
                    .nth(1)
                    .unwrap()
                    .trim_start_matches("ed25519 ")
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(ed_only.scheme(), Scheme::Ed25519);
        let bytes = sample().0.to_signed_bytes(&ed_only).unwrap();
        let err = ok(&bytes, &hv).unwrap_err();
        assert!(
            err.to_string().contains("requires ed25519+ml-dsa-65"),
            "{err}"
        );
        // Flipping the flag to claim hybrid doesn't help either.
        let mut claimed = bytes.clone();
        claimed[4] = HYBRID;
        assert!(ok(&claimed, &hv).is_err());
        // An Ed25519 device (legacy) accepts it, and a hybrid manifest too.
        let classic = ed_only.verify_key();
        assert!(ok(&bytes, &classic).is_ok());
        assert!(ok(&sample().0.to_signed_bytes(&hk).unwrap(), &classic).is_ok());
        // A pack signature is never a manifest signature.
        let body = sample().0.body(Scheme::Hybrid);
        let mut forged = body.clone();
        forged.extend_from_slice(&hk.sign(&body).unwrap());
        assert!(ok(&forged, &hv).is_err());
    }

    #[test]
    fn truncated_and_trailing_bytes_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let bytes = sample().0.to_signed_bytes(&k).unwrap();
        for n in [0, 3, 22, 23, 100, bytes.len() - 1] {
            assert!(ok(&bytes[..n], &v).is_err(), "cut at {n}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(ok(&longer, &v).is_err());
        // Validly signed, but with a byte after the last entry.
        let mut body = sample().0.body(Scheme::Hybrid);
        assert!(ok(&sign_raw(&k, &body), &v).is_ok(), "control");
        body.push(0);
        let err = ok(&sign_raw(&k, &body), &v).unwrap_err();
        assert!(err.to_string().contains("trailing"), "{err}");
        // Validly signed, but the count promises more entries than exist.
        let mut body = sample().0.body(Scheme::Hybrid);
        body[22] = 3;
        let err = ok(&sign_raw(&k, &body), &v).unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    #[test]
    fn duplicate_entries_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let a = pack(1, b"a");
        let b = pack(2, b"b");
        let e = |n: &str, p: &[u8]| Entry::for_pack(n, p).unwrap();
        assert!(Manifest::build(1, NOW + 9, vec![e("x", &a), e("y", &b)]).is_ok());
        assert!(Manifest::build(1, NOW + 9, vec![e("x", &a), e("x", &b)]).is_err());
        assert!(Manifest::build(1, NOW + 9, vec![e("x", &a), e("y", &a)]).is_err());
        // Signed bytes with a duplicate name, or out of order: refused.
        let good = Manifest::build(1, NOW + 9, vec![e("x", &a), e("y", &b)]).unwrap();
        let body = good.body(Scheme::Hybrid);
        assert!(ok(&sign_raw(&k, &body), &v).is_ok(), "control");
        let first = 23..23 + entry_fixed_bytes(HashSuite::Sha256) + 1;
        let second = first.end..body.len();
        let mut dup = body[..23].to_vec();
        dup.extend_from_slice(&body[first.clone()]);
        dup.extend_from_slice(&body[first.clone()]);
        assert!(ok(&sign_raw(&k, &dup), &v).is_err(), "duplicate entry");
        let mut swapped = body[..23].to_vec();
        swapped.extend_from_slice(&body[second]);
        swapped.extend_from_slice(&body[first]);
        let err = ok(&sign_raw(&k, &swapped), &v).unwrap_err();
        assert!(err.to_string().contains("ascending"), "{err}");
    }

    #[test]
    fn oversize_refused() {
        let (k, v) = keys(Scheme::Hybrid);
        let entries = |n: usize| {
            (0..n)
                .map(|i| Entry::for_pack(&format!("p{i:05}"), &pack(1, &i.to_be_bytes())).unwrap())
                .collect::<Vec<_>>()
        };
        let full = Manifest::build(1, NOW + 9, entries(MAX_ENTRIES)).unwrap();
        let bytes = full.to_signed_bytes(&k).unwrap();
        assert!(bytes.len() <= MAX_MANIFEST_BYTES);
        assert!(ok(&bytes, &v).is_ok(), "the limit itself is fine");
        assert!(Manifest::build(1, NOW + 9, entries(MAX_ENTRIES + 1)).is_err());
        assert!(Manifest::build(1, NOW + 9, vec![]).is_err(), "empty");
        // A signed count over the limit, or zero.
        let mut body = full.body(Scheme::Hybrid);
        body[21..23].copy_from_slice(&((MAX_ENTRIES + 1) as u16).to_be_bytes());
        assert!(ok(&sign_raw(&k, &body), &v).is_err());
        body[21..23].copy_from_slice(&0u16.to_be_bytes());
        assert!(ok(&sign_raw(&k, &body), &v).is_err());
        // Bigger than the byte limit: refused before any work.
        let huge = vec![0u8; MAX_MANIFEST_BYTES + 1];
        assert!(matches!(ok(&huge, &v), Err(PackError::TooLarge(_))));
        // Names: longest allowed, one too long, empty.
        let long = "n".repeat(MAX_NAME_BYTES);
        assert!(Entry::for_pack(&long, &pack(1, b"z")).is_ok());
        assert!(Entry::for_pack(&format!("{long}n"), &pack(1, b"z")).is_err());
        assert!(Entry::for_pack("", &pack(1, b"z")).is_err());
    }

    #[test]
    fn header_fields_validated() {
        let (k, v) = keys(Scheme::Hybrid);
        let body = sample().0.body(Scheme::Hybrid);
        let edit = |at: usize, val: &[u8]| {
            let mut b = body.clone();
            b[at..at + val.len()].copy_from_slice(val);
            sign_raw(&k, &b)
        };
        assert!(ok(&edit(0, b"SPK"), &v).is_err(), "pack magic");
        assert!(ok(&edit(3, &[2]), &v).is_err(), "format version");
        // Unknown bits, and the ML-DSA-87 bit without the hybrid bit.
        for flags in [HYBRID | 4, HYBRID | 0x80, ML_DSA_87, 0xff] {
            assert!(ok(&edit(4, &[flags]), &v).is_err(), "flags {flags:#04x}");
        }
        assert!(ok(&edit(5, &0u64.to_be_bytes()), &v).is_err(), "version 0");
        assert!(ok(&edit(13, &0u64.to_be_bytes()), &v).is_err(), "no expiry");
    }

    #[test]
    fn names_validated() {
        for good in ["a", "sensor/a.env", "A-Z_0.9", "x/y/z"] {
            assert!(validate_name(good.as_bytes()).is_ok(), "{good}");
        }
        for bad in [
            "", "/abs", ".hidden", "a/../b", "a//b", "sp ace", "a=b", "é", "a\\b", "a\0",
        ] {
            assert!(validate_name(bad.as_bytes()).is_err(), "{bad:?}");
        }
        // A signed entry with a bad name is refused when parsed.
        let (k, v) = keys(Scheme::Hybrid);
        let mut body = sample().0.body(Scheme::Hybrid);
        body[24] = b'/'; // first byte of the first name
        assert!(ok(&sign_raw(&k, &body), &v).is_err());
    }

    #[test]
    fn hash_is_the_suites() {
        // FIPS 180-2 test vector.
        assert_eq!(
            hex(pack_hash(HashSuite::Sha256, b"abc").as_bytes()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        for suite in HashSuite::ALL {
            assert_eq!(pack_hash(suite, b"abc"), suite.digest(b"abc"));
        }
    }

    #[test]
    fn every_suite_round_trips_with_its_own_layout() {
        let (k, v) = keys(Scheme::Hybrid87);
        for suite in HashSuite::ALL {
            let (m, a) = suite_manifest(suite);
            assert_eq!(m.suite(), suite);
            assert_eq!(m.entries[0].hash.as_bytes().len(), suite.bytes());
            let bytes = m.to_signed_bytes(&k).unwrap();
            assert_eq!(bytes[3], suite.version());
            assert_eq!(
                bytes.len(),
                HEADER_BYTES + entry_fixed_bytes(suite) + 1 + Scheme::Hybrid87.signature_bytes()
            );
            let got = verify(&bytes, &v, with_min(suite), &Fixed(NOW)).unwrap();
            assert_eq!(got.manifest, m);
            assert!(got.authorize("a", &a, 0).is_ok());
        }
    }

    #[test]
    fn one_manifest_never_mixes_suites() {
        for x in HashSuite::ALL {
            for y in HashSuite::ALL.into_iter().filter(|&y| y != x) {
                let r = Manifest::build(
                    1,
                    NOW + 60,
                    vec![
                        Entry::for_pack("a", &suite_pack(x, 1, b"1")).unwrap(),
                        Entry::for_pack("b", &suite_pack(y, 1, b"2")).unwrap(),
                    ],
                );
                let e = r.unwrap_err().to_string();
                assert!(e.contains("one hash suite"), "{e}");
            }
        }
    }

    #[test]
    fn a_minimum_suite_refuses_weaker_manifests_before_the_signature() {
        let (k, v) = keys(Scheme::Hybrid);
        for made in HashSuite::ALL {
            let mut bytes = suite_manifest(made).0.to_signed_bytes(&k).unwrap();
            for min in HashSuite::ALL {
                let r = verify(&bytes, &v, with_min(min), &Fixed(NOW));
                assert_eq!(r.is_ok(), made >= min, "{made:?} vs {min:?}");
            }
            // weaker than the minimum: refused even with a broken signature
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            if made < HashSuite::Sha512 {
                let e = verify(&bytes, &v, with_min(HashSuite::Sha512), &Fixed(NOW))
                    .unwrap_err()
                    .to_string();
                assert!(e.contains("manifest uses"), "{e}");
            }
        }
    }

    #[test]
    fn the_version_byte_is_signed() {
        let (k, v) = keys(Scheme::Hybrid);
        for made in HashSuite::ALL {
            let bytes = suite_manifest(made).0.to_signed_bytes(&k).unwrap();
            for to in [0u8, 1, 2, 3, 4, 255] {
                if to == made.version() {
                    continue;
                }
                let mut b = bytes.clone();
                b[3] = to;
                assert!(ok(&b, &v).is_err(), "{made:?} relabelled {to}");
            }
        }
    }

    #[test]
    fn a_pack_of_another_suite_is_refused_even_with_equal_contents() {
        let (k, v) = keys(Scheme::Hybrid);
        let (m, a) = suite_manifest(HashSuite::Sha384);
        let bytes = m.to_signed_bytes(&k).unwrap();
        let got = verify(&bytes, &v, legacy(), &Fixed(NOW)).unwrap();
        for other in [HashSuite::Sha256, HashSuite::Sha512] {
            let mut p = a.clone();
            p[3] = other.version();
            let e = got.authorize("a", &p, 0).unwrap_err().to_string();
            assert!(e.contains("hash suite"), "{e}");
        }
        assert!(got.authorize("a", &a, 0).is_ok());
    }

    #[test]
    fn manifest_flags_are_canonical() {
        assert_eq!(Scheme::ALL.map(scheme_flags), [0, 1, 3, 2]);
        for f in 0..=255u8 {
            match scheme_of_flags(f) {
                Ok(s) => assert_eq!(scheme_flags(s), f),
                Err(_) => assert!(![0, 1, 2, 3].contains(&f), "{f}"),
            }
        }
    }

    #[test]
    fn manifest_levels_never_stand_in_for_each_other() {
        let (k65, v65) = keys(Scheme::Hybrid);
        let (k87, v87) = keys(Scheme::Hybrid87);
        let (kc, _) = keys(Scheme::Ed25519);
        let m = sample().0;
        let b65 = m.to_signed_bytes(&k65).unwrap();
        let b87 = m.to_signed_bytes(&k87).unwrap();
        let bc = m.to_signed_bytes(&kc).unwrap();
        assert_eq!(ok(&b87, &v87).unwrap().scheme, Scheme::Hybrid87);
        for bytes in [&b65, &bc] {
            let err = ok(bytes, &v87).unwrap_err().to_string();
            assert!(err.contains("requires ed25519+ml-dsa-87"), "{err}");
        }
        let err = ok(&b87, &v65).unwrap_err().to_string();
        assert!(err.contains("requires ed25519+ml-dsa-65"), "{err}");
        // The level bit is signed: clearing or setting it fails.
        let mut cleared = b87.clone();
        cleared[4] = HYBRID;
        let mut set = b65.clone();
        set[4] = HYBRID | ML_DSA_87;
        assert!(ok(&cleared, &v87).is_err() && ok(&cleared, &v65).is_err());
        assert!(ok(&set, &v87).is_err() && ok(&set, &v65).is_err());
    }

    #[test]
    fn pure_ml_dsa_87_manifests_round_trip_and_stay_apart() {
        let (kp, vp) = keys(Scheme::MlDsa87);
        let (k87, v87) = keys(Scheme::Hybrid87);
        let (k65, v65) = keys(Scheme::Hybrid);
        let (kc, vc) = keys(Scheme::Ed25519);
        let m = sample().0;
        let bp = m.to_signed_bytes(&kp).unwrap();
        assert_eq!(bp[4], ML_DSA_87, "flags: ML-DSA-87 alone");
        assert_eq!(ok(&bp, &vp).unwrap().scheme, Scheme::MlDsa87);
        for bytes in [
            m.to_signed_bytes(&k87).unwrap(),
            m.to_signed_bytes(&k65).unwrap(),
            m.to_signed_bytes(&kc).unwrap(),
        ] {
            let err = ok(&bytes, &vp).unwrap_err().to_string();
            assert!(err.contains("requires ml-dsa-87"), "{err}");
        }
        for v in [&v87, &v65, &vc] {
            assert!(ok(&bp, v).is_err());
        }
        // The flags are signed: setting HYBRID on a pure manifest fails.
        let mut set = bp.clone();
        set[4] = HYBRID | ML_DSA_87;
        assert!(ok(&set, &vp).is_err() && ok(&set, &v87).is_err());
        for i in (0..bp.len()).step_by(257).chain([bp.len() - 1]) {
            let mut bad = bp.clone();
            bad[i] ^= 0x01;
            assert!(ok(&bad, &vp).is_err(), "byte {i}");
        }
    }
}
