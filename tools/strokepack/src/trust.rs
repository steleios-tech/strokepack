//! Trust roots: key rotation and delegated roles.
//!
//! A device that holds one fixed verify key must be reflashed to replace it.
//! With a trust root it holds a signed file that names the keys it trusts:
//!
//! * **Root keys** (`threshold` of them must sign) approve the next root.
//!   They never sign manifests, so they can stay offline.
//! * **Roles** each name signing keys and the pack names they may sign
//!   manifests for: `planes/` covers every name under `planes/`, a name
//!   without a trailing `/` covers only itself. A stolen role key can't sign
//!   for names outside its role.
//!
//! Rotation: a device accepts root N+1 only if it is signed by `threshold`
//! of root N's root keys **and** by `threshold` of its own root keys, and
//! its version is exactly N+1. So a thief needs `threshold` keys of the root
//! the device trusts now; a key dropped from a root is no longer trusted
//! after the device moves on; and a device never moves back.
//!
//! ```text
//! "SPT" | format 1 to 4 | root version u64 BE | expires u64 BE (Unix s)
//!   | key count u8 (1-16) | keys: [level u8] public key
//!       (hybrid: Ed25519 32 | ML-DSA-65 1952, or with ML-DSA-87 2592;
//!       pure: ML-DSA-87 2592)
//!   | threshold u8 | root key count u8 | root key indices u8 (ascending)
//!   | role count u8 (0-16) | roles, ascending by name:
//!       name length u8 | name | key count u8 | key indices u8 (ascending)
//!       | prefix count u8 (1-16) | prefixes: length u8 | prefix
//!   | signature count u8 (0-32) | signatures, ascending by key id:
//!       key id (hash of the public key: SHA-256 32, SHA-384 48 or
//!       SHA-512 64, by format) | [level u8]
//!       | signature (hybrid 3373, or with ML-DSA-87 4691; pure 4627)
//! ```
//!
//! Format 1 has no level bytes: every key and signature is ML-DSA-65, and
//! such roots are byte-for-byte what earlier builds wrote. A root that lists
//! any ML-DSA-87 key is format 2, where each key and each signature starts
//! with its level: 65 or 87 (hybrid), or 187 (ML-DSA-87 alone, no Ed25519
//! part); so a fleet can rotate from ML-DSA-65 keys to ML-DSA-87 keys, or
//! to pure ML-DSA-87 keys (the old root's keys sign the new root). A format-1 root
//! can't hold an ML-DSA-87 signature, so moving back from ML-DSA-87 root
//! keys to an all-ML-DSA-65 root is refused. Each signature must match the
//! level of the key that checks it (see `signing`).
//!
//! Formats 3 and 4 are format 2 with SHA-384 and SHA-512 key ids: the
//! root's hash suite (spec line `hash sha384` or `hash sha512`). The suite
//! is also the minimum for every manifest and pack a device checks under
//! the root, and a root can only be followed by one of the same or a
//! stronger suite, so a fleet moved to SHA-384 can't be moved back.
//!
//! Signatures cover every byte before the signature count, with their own
//! ML-DSA context (`strokepack/root/v1`). Keys are post-quantum (hybrid or
//! pure ML-DSA-87; never Ed25519 alone) and distinct;
//! a root key can't also be a role key. Signatures by keys the check doesn't
//! use are ignored; a signature by a key it uses must verify, or the root is
//! refused (fail closed).

use crate::error::PackError;
use crate::hash::{Hash, HashSuite, MAX_HASH_BYTES};
use crate::manifest::{Clock, Reader, validate_name};
use crate::signing::{
    HYBRID_87_PUBLIC_BYTES, HYBRID_87_SIG_BYTES, HYBRID_PUBLIC_BYTES, Purpose, Scheme, SignKey,
    VerifyKey,
};

pub const MAGIC: &[u8; 3] = b"SPT";
/// SHA-256 key ids; all keys and signatures ML-DSA-65, no level bytes.
const FORMAT_1: u8 = 1;
/// SHA-256 key ids; level bytes before every key and signature (any
/// ML-DSA-87 key listed).
const FORMAT_2: u8 = 2;
/// As format 2, with SHA-384 key ids.
const FORMAT_3: u8 = 3;
/// As format 2, with SHA-512 key ids.
const FORMAT_4: u8 = 4;
const LEVEL_65: u8 = 65;
const LEVEL_87: u8 = 87;
/// ML-DSA-87 alone (no Ed25519 part).
const LEVEL_87_PURE: u8 = 187;
pub const MAX_KEYS: usize = 16;
pub const MAX_ROLES: usize = 16;
pub const MAX_PREFIXES: usize = 16;
pub const MAX_SIGNATURES: usize = 32;
/// Longest a root may live: a device refuses one that expires further ahead.
pub const MAX_ROOT_LIFETIME_SECS: u64 = 3 * 366 * 86_400;
pub const MAX_ROOT_BYTES: usize = 4
    + 16
    + 1
    + MAX_KEYS * (1 + HYBRID_87_PUBLIC_BYTES)
    + 2
    + MAX_KEYS
    + 1
    + MAX_ROLES * (1 + 64 + 1 + MAX_KEYS + 1 + MAX_PREFIXES * 65)
    + 1
    + MAX_SIGNATURES * (MAX_HASH_BYTES + 1 + HYBRID_87_SIG_BYTES);

/// The hash suite of a format, and whether it has level bytes.
fn format_layout(format: u8) -> Result<(HashSuite, bool), PackError> {
    match format {
        FORMAT_1 => Ok((HashSuite::Sha256, false)),
        FORMAT_2 => Ok((HashSuite::Sha256, true)),
        FORMAT_3 => Ok((HashSuite::Sha384, true)),
        FORMAT_4 => Ok((HashSuite::Sha512, true)),
        _ => Err(bad(&format!("has unknown format version {format}"))),
    }
}

/// The scheme of a raw public key, from its length (every post-quantum
/// scheme's key has a different length).
pub fn key_scheme(raw: &[u8]) -> Result<Scheme, PackError> {
    Scheme::pq_from_public_len(raw.len()).ok_or_else(|| bad("lists a key of the wrong length"))
}

fn level_byte(scheme: Scheme) -> u8 {
    match scheme {
        Scheme::Hybrid87 => LEVEL_87,
        Scheme::MlDsa87 => LEVEL_87_PURE,
        _ => LEVEL_65,
    }
}

fn level_scheme(level: u8) -> Result<Scheme, PackError> {
    match level {
        LEVEL_65 => Ok(Scheme::Hybrid),
        LEVEL_87 => Ok(Scheme::Hybrid87),
        LEVEL_87_PURE => Ok(Scheme::MlDsa87),
        _ => Err(bad(&format!("has unknown ML-DSA level {level}"))),
    }
}

/// The hash of a raw hybrid public key, under a root's suite.
pub type KeyId = Hash;

pub fn key_id(suite: HashSuite, public: &[u8]) -> KeyId {
    suite.digest(public)
}

/// A role: which keys may sign manifests for which pack names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub keys: Vec<u8>,
    pub prefixes: Vec<String>,
}

/// `prefix` covers `name`: equal, or `prefix` ends with `/` and starts it.
pub fn covers(prefix: &str, name: &str) -> bool {
    if prefix.ends_with('/') {
        name.starts_with(prefix) && name.len() > prefix.len()
    } else {
        name == prefix
    }
}

/// The unsigned part of a root.
#[derive(Clone)]
pub struct Root {
    pub version: u64,
    pub expires: u64,
    /// Post-quantum public keys, raw (`HYBRID_PUBLIC_BYTES`,
    /// `HYBRID_87_PUBLIC_BYTES` or `PURE_87_PUBLIC_BYTES` each).
    pub keys: Vec<Vec<u8>>,
    pub threshold: u8,
    pub root_keys: Vec<u8>,
    pub roles: Vec<Role>,
    /// Key ids, and the minimum suite of what is checked under this root.
    pub hash: HashSuite,
}

/// A root and its signatures, as read from a file.
#[derive(Clone)]
pub struct SignedRoot {
    pub root: Root,
    /// The bytes the signatures cover.
    signed: Vec<u8>,
    pub signatures: Vec<(KeyId, Vec<u8>)>,
    verifiers: Vec<VerifyKey>,
}

fn bad(why: &str) -> PackError {
    PackError::Format(format!("trust root {why}"))
}

/// Indices: 1 to `MAX_KEYS`, strictly ascending, each below `count`.
fn check_indices(ix: &[u8], count: usize, what: &str) -> Result<(), PackError> {
    if ix.is_empty() || ix.len() > MAX_KEYS {
        return Err(bad(&format!("{what} must list 1 to {MAX_KEYS} keys")));
    }
    if ix.windows(2).any(|w| w[0] >= w[1]) || ix.iter().any(|&i| i as usize >= count) {
        return Err(bad(&format!(
            "{what} key indices must be ascending and in range"
        )));
    }
    Ok(())
}

impl Root {
    /// Every rule a root must meet, for the builder and the device alike.
    pub fn validate(&self) -> Result<(), PackError> {
        if self.version == 0 || self.expires == 0 {
            return Err(bad("version and expiry start at 1"));
        }
        if self.keys.is_empty() || self.keys.len() > MAX_KEYS {
            return Err(bad(&format!("must list 1 to {MAX_KEYS} keys")));
        }
        for k in &self.keys {
            key_scheme(k)?;
        }
        let ids = self.key_ids();
        for (i, a) in ids.iter().enumerate() {
            if ids[..i].contains(a) {
                return Err(bad("lists a key twice"));
            }
        }
        check_indices(&self.root_keys, self.keys.len(), "the root role")?;
        if self.threshold == 0 || self.threshold as usize > self.root_keys.len() {
            return Err(bad("threshold must be 1 to the number of root keys"));
        }
        if self.roles.len() > MAX_ROLES {
            return Err(bad(&format!("may have at most {MAX_ROLES} roles")));
        }
        if self
            .roles
            .windows(2)
            .any(|w| w[0].name.as_bytes() >= w[1].name.as_bytes())
        {
            return Err(bad("roles must be in strictly ascending name order"));
        }
        let mut used = vec![false; self.keys.len()];
        for role in &self.roles {
            validate_name(role.name.as_bytes())?;
            check_indices(&role.keys, self.keys.len(), "a role")?;
            if role.keys.iter().any(|k| self.root_keys.contains(k)) {
                return Err(bad("uses a root key in a role: root keys only sign roots"));
            }
            for &k in &role.keys {
                used[k as usize] = true;
            }
            if role.prefixes.is_empty() || role.prefixes.len() > MAX_PREFIXES {
                return Err(bad(&format!(
                    "role prefixes must number 1 to {MAX_PREFIXES}"
                )));
            }
            for p in &role.prefixes {
                validate_name(p.as_bytes())?;
            }
        }
        for &k in &self.root_keys {
            used[k as usize] = true;
        }
        if used.iter().any(|u| !u) {
            return Err(bad("lists a key no role uses"));
        }
        Ok(())
    }

    /// SHA-256: format 1 if every key is ML-DSA-65, else format 2.
    /// SHA-384: format 3. SHA-512: format 4.
    pub fn format(&self) -> u8 {
        match self.hash {
            HashSuite::Sha256 if self.keys.iter().all(|k| k.len() == HYBRID_PUBLIC_BYTES) => {
                FORMAT_1
            }
            HashSuite::Sha256 => FORMAT_2,
            HashSuite::Sha384 => FORMAT_3,
            HashSuite::Sha512 => FORMAT_4,
        }
    }

    /// Whether keys and signatures carry level bytes (every format but 1).
    fn has_levels(&self) -> bool {
        self.format() != FORMAT_1
    }

    /// The signed bytes (everything before the signature count).
    pub fn encode(&self) -> Result<Vec<u8>, PackError> {
        self.validate()?;
        let format = self.format();
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(format);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.push(self.keys.len() as u8);
        for k in &self.keys {
            if format != FORMAT_1 {
                out.push(level_byte(key_scheme(k)?));
            }
            out.extend_from_slice(k);
        }
        out.push(self.threshold);
        out.push(self.root_keys.len() as u8);
        out.extend_from_slice(&self.root_keys);
        out.push(self.roles.len() as u8);
        for r in &self.roles {
            out.push(r.name.len() as u8);
            out.extend_from_slice(r.name.as_bytes());
            out.push(r.keys.len() as u8);
            out.extend_from_slice(&r.keys);
            out.push(r.prefixes.len() as u8);
            for p in &r.prefixes {
                out.push(p.len() as u8);
                out.extend_from_slice(p.as_bytes());
            }
        }
        Ok(out)
    }

    pub fn key_ids(&self) -> Vec<KeyId> {
        self.key_ids_in(self.hash)
    }

    /// The key ids under `suite` (a newer root's, when it is checked
    /// against this root's keys).
    fn key_ids_in(&self, suite: HashSuite) -> Vec<KeyId> {
        self.keys.iter().map(|k| key_id(suite, k)).collect()
    }
}

fn name_field(r: &mut Reader) -> Result<String, PackError> {
    let len = r.u8()? as usize;
    Ok(validate_name(r.take(len)?)?.to_string())
}

impl SignedRoot {
    /// A new, unsigned root.
    pub fn new(root: Root) -> Result<SignedRoot, PackError> {
        let signed = root.encode()?;
        let verifiers = root
            .keys
            .iter()
            .map(|k| VerifyKey::from_raw_bytes(key_scheme(k)?, k))
            .collect::<Result<_, _>>()?;
        Ok(SignedRoot {
            root,
            signed,
            signatures: vec![],
            verifiers,
        })
    }

    /// Strict parse: structure only; signatures are checked by `check_*`.
    pub fn parse(bytes: &[u8]) -> Result<SignedRoot, PackError> {
        if bytes.len() > MAX_ROOT_BYTES {
            return Err(PackError::TooLarge(MAX_ROOT_BYTES));
        }
        if bytes.len() < 4 || &bytes[..3] != MAGIC {
            return Err(bad("is not a strokepack trust root"));
        }
        let format = bytes[3];
        let (hash, levels) = format_layout(format)?;
        let mut r = Reader { bytes, at: 4 };
        let version = r.u64()?;
        let expires = r.u64()?;
        let key_count = r.u8()? as usize;
        let mut keys = Vec::with_capacity(key_count.min(MAX_KEYS));
        for _ in 0..key_count.min(MAX_KEYS + 1) {
            let scheme = if levels {
                level_scheme(r.u8()?)?
            } else {
                Scheme::Hybrid
            };
            let len = scheme.raw_public_bytes().expect("hybrid");
            keys.push(r.take(len)?.to_vec());
        }
        let threshold = r.u8()?;
        let n = r.u8()? as usize;
        let root_keys = r.take(n)?.to_vec();
        let role_count = r.u8()? as usize;
        let mut roles = Vec::new();
        for _ in 0..role_count.min(MAX_ROLES + 1) {
            let name = name_field(&mut r)?;
            let n = r.u8()? as usize;
            let keys = r.take(n)?.to_vec();
            let n = r.u8()? as usize;
            let mut prefixes = Vec::with_capacity(n);
            for _ in 0..n.min(MAX_PREFIXES + 1) {
                prefixes.push(name_field(&mut r)?);
            }
            roles.push(Role {
                name,
                keys,
                prefixes,
            });
        }
        let root = Root {
            version,
            expires,
            keys,
            threshold,
            root_keys,
            roles,
            hash,
        };
        let mut out = SignedRoot::new(root)?;
        if out.signed.as_slice() != &bytes[..r.at] {
            return Err(bad("is not in canonical form"));
        }
        let count = r.u8()? as usize;
        if count > MAX_SIGNATURES {
            return Err(bad(&format!("has more than {MAX_SIGNATURES} signatures")));
        }
        for _ in 0..count {
            let id = Hash::from_slice(r.take(hash.bytes())?);
            let scheme = if levels {
                level_scheme(r.u8()?)?
            } else {
                Scheme::Hybrid
            };
            let sig = r.take(scheme.signature_bytes())?.to_vec();
            if out.signatures.last().is_some_and(|(last, _)| *last >= id) {
                return Err(bad("signatures must be in strictly ascending key-id order"));
            }
            out.signatures.push((id, sig));
        }
        if r.at != bytes.len() {
            return Err(bad("has bytes after the last signature"));
        }
        Ok(out)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let levels = self.root.has_levels();
        let mut out = self.signed.clone();
        out.push(self.signatures.len() as u8);
        for (id, sig) in &self.signatures {
            out.extend_from_slice(id.as_bytes());
            if levels {
                let scheme = Scheme::pq_from_signature_len(sig.len()).expect("checked");
                out.push(level_byte(scheme));
            }
            out.extend_from_slice(sig);
        }
        out
    }

    /// Adds `key`'s signature (a post-quantum key; any key, so that the
    /// previous root's keys can approve a rotation). Each key signs once.
    pub fn add_signature(&mut self, key: &SignKey) -> Result<KeyId, PackError> {
        let public = key
            .verify_key()
            .to_raw_bytes()
            .ok_or_else(|| bad("signing keys must be post-quantum (hybrid or ML-DSA-87)"))?;
        if key.scheme() != Scheme::Hybrid && self.root.format() == FORMAT_1 {
            return Err(bad(
                "lists only ML-DSA-65 keys, so it can't carry an ML-DSA-87 signature",
            ));
        }
        let id = key_id(self.root.hash, &public);
        let at = match self.signatures.binary_search_by(|(k, _)| k.cmp(&id)) {
            Ok(_) => return Err(bad("is already signed by this key")),
            Err(at) => at,
        };
        if self.signatures.len() >= MAX_SIGNATURES {
            return Err(bad(&format!("has {MAX_SIGNATURES} signatures already")));
        }
        let sig = key.sign_for(&self.signed, Purpose::Root)?;
        self.signatures.insert(at, (id, sig));
        Ok(id)
    }

    /// How many of `by`'s root keys signed this root. A signature by one of
    /// them that doesn't verify refuses the root. Signatures are listed by
    /// key ids under this root's suite, so `by`'s keys are looked up that way.
    fn approvals(&self, by: &SignedRoot) -> Result<usize, PackError> {
        let ids = by.root.key_ids_in(self.root.hash);
        let mut count = 0;
        for &k in &by.root.root_keys {
            let id = &ids[k as usize];
            if let Ok(at) = self.signatures.binary_search_by(|(s, _)| s.cmp(id)) {
                let sig = &self.signatures[at].1;
                let scheme = Scheme::pq_from_signature_len(sig.len())
                    .ok_or_else(|| bad("holds a signature of the wrong length"))?;
                by.verifiers[k as usize].verify_for(&self.signed, sig, scheme, Purpose::Root)?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// The root is approved by `threshold` of its own root keys.
    pub fn check_self(&self) -> Result<(), PackError> {
        let n = self.approvals(self)?;
        if n < self.root.threshold as usize {
            return Err(PackError::Signature(format!(
                "trust root {} has {n} of the {} root-key signatures it needs",
                self.root.version, self.root.threshold
            )));
        }
        Ok(())
    }

    /// `next` may replace `self`: version + 1, approved by `self`'s root
    /// threshold and by its own.
    pub fn check_successor(&self, next: &SignedRoot) -> Result<(), PackError> {
        if self.root.version.checked_add(1) != Some(next.root.version) {
            return Err(PackError::Rollback(format!(
                "trust root {} can't follow {}: versions go up one at a time",
                next.root.version, self.root.version
            )));
        }
        if next.root.hash < self.root.hash {
            return Err(PackError::Rollback(format!(
                "trust root {} uses {}, weaker than root {}'s {}",
                next.root.version,
                next.root.hash.name(),
                self.root.version,
                self.root.hash.name()
            )));
        }
        let n = next.approvals(self)?;
        if n < self.root.threshold as usize {
            return Err(PackError::Signature(format!(
                "trust root {} has {n} of the {} signatures it needs from root {}'s keys",
                next.root.version, self.root.threshold, self.root.version
            )));
        }
        next.check_self()
    }

    /// Fit to use now: self-approved, unexpired, not too far ahead.
    pub fn check_current(&self, clock: &dyn Clock) -> Result<(), PackError> {
        self.check_self()?;
        let now = clock.now_unix()?;
        if now < crate::manifest::MIN_PLAUSIBLE_UNIX {
            return Err(PackError::Expired(
                "device clock is not set: trust root expiry can't be checked".into(),
            ));
        }
        if now >= self.root.expires {
            return Err(PackError::Expired(format!(
                "trust root {} expired",
                self.root.version
            )));
        }
        if self.root.expires - now > MAX_ROOT_LIFETIME_SECS {
            return Err(PackError::Expired(format!(
                "trust root {} expires too far ahead",
                self.root.version
            )));
        }
        Ok(())
    }

    /// The keys whose roles cover `name`, with their role names (each key
    /// once, in key order). Empty if no role covers it.
    pub fn signers_for(&self, name: &str) -> Vec<(&VerifyKey, &str)> {
        let mut out: Vec<(u8, &str)> = Vec::new();
        for role in &self.root.roles {
            if role.prefixes.iter().any(|p| covers(p, name)) {
                for &k in &role.keys {
                    if !out.iter().any(|(o, _)| *o == k) {
                        out.push((k, &role.name));
                    }
                }
            }
        }
        out.sort_by_key(|(k, _)| *k);
        out.into_iter()
            .map(|(k, role)| (&self.verifiers[k as usize], role))
            .collect()
    }
}

/// Builds a root from a spec file (the builder's `strokepack root`):
///
/// ```text
/// version 2
/// expires-in 31536000
/// threshold 2
/// root-key keys/root-a.pub
/// root-key keys/root-b.pub
/// role planes keys planes.pub prefixes planes/
/// hash sha384    # optional: sha384 (the default), sha512 or sha256
/// ```
///
/// `#` starts a comment. Key files are read through `read_key`.
pub fn root_from_spec(
    spec: &str,
    now: u64,
    read_key: &dyn Fn(&str) -> Result<VerifyKey, PackError>,
) -> Result<Root, PackError> {
    let err = |line: usize, why: &str| PackError::Format(format!("root spec line {line}: {why}"));
    let (mut version, mut expires_in, mut threshold) = (None, None, None);
    let mut keys: Vec<Vec<u8>> = vec![];
    let index_of = |k: VerifyKey, keys: &mut Vec<Vec<u8>>| -> Result<u8, PackError> {
        let raw = k
            .to_raw_bytes()
            .ok_or_else(|| bad("keys must be post-quantum (hybrid or ML-DSA-87)"))?;
        if let Some(i) = keys.iter().position(|x| *x == raw) {
            return Ok(i as u8);
        }
        if keys.len() == MAX_KEYS {
            return Err(bad(&format!("may list at most {MAX_KEYS} keys")));
        }
        keys.push(raw);
        Ok((keys.len() - 1) as u8)
    };
    let mut root_keys = vec![];
    let mut roles: Vec<Role> = vec![];
    let mut hash: Option<HashSuite> = None;
    for (n, line) in spec.lines().enumerate() {
        let n = n + 1;
        let line = line.split('#').next().unwrap_or("").trim();
        let words: Vec<&str> = line.split_whitespace().collect();
        let number = |slot: &mut Option<u64>, w: &[&str]| -> Result<(), PackError> {
            let v = match w {
                [v] => v.parse::<u64>().ok().filter(|&v| v > 0),
                _ => None,
            }
            .ok_or_else(|| err(n, "needs one whole number from 1"))?;
            if slot.replace(v).is_some() {
                return Err(err(n, "given twice"));
            }
            Ok(())
        };
        match words.as_slice() {
            [] => {}
            ["version", rest @ ..] => number(&mut version, rest)?,
            ["expires-in", rest @ ..] => number(&mut expires_in, rest)?,
            ["threshold", rest @ ..] => number(&mut threshold, rest)?,
            ["hash", rest @ ..] => {
                let suite = match rest {
                    [name] => HashSuite::parse(name).map_err(|e| err(n, &e))?,
                    _ => return Err(err(n, "expected: hash sha256, sha384 or sha512")),
                };
                if hash.replace(suite).is_some() {
                    return Err(err(n, "given twice"));
                }
            }
            ["root-key", path] => {
                let i = index_of(read_key(path)?, &mut keys)?;
                if root_keys.contains(&i) {
                    return Err(err(n, "root key listed twice"));
                }
                root_keys.push(i);
            }
            ["role", name, "keys", rest @ ..] => {
                let at = rest
                    .iter()
                    .position(|w| *w == "prefixes")
                    .ok_or_else(|| err(n, "expected: role <name> keys <pub>... prefixes <p>..."))?;
                let mut role_keys = vec![];
                for path in &rest[..at] {
                    let i = index_of(read_key(path)?, &mut keys)?;
                    if role_keys.contains(&i) {
                        return Err(err(n, "role key listed twice"));
                    }
                    role_keys.push(i);
                }
                role_keys.sort_unstable();
                let mut prefixes: Vec<String> =
                    rest[at + 1..].iter().map(|p| p.to_string()).collect();
                prefixes.sort();
                if prefixes.windows(2).any(|w| w[0] == w[1]) {
                    return Err(err(n, "prefix listed twice"));
                }
                if roles.iter().any(|r| r.name == *name) {
                    return Err(err(n, "role defined twice"));
                }
                roles.push(Role {
                    name: name.to_string(),
                    keys: role_keys,
                    prefixes,
                });
            }
            _ => return Err(err(n, "unknown line")),
        }
    }
    let expires_in = expires_in.ok_or_else(|| bad("spec needs expires-in"))?;
    if expires_in > MAX_ROOT_LIFETIME_SECS {
        return Err(bad(&format!(
            "expires-in must be at most {MAX_ROOT_LIFETIME_SECS} seconds"
        )));
    }
    root_keys.sort_unstable();
    roles.sort_by(|a, b| a.name.cmp(&b.name));
    let root = Root {
        version: version.ok_or_else(|| bad("spec needs version"))?,
        expires: now
            .checked_add(expires_in)
            .ok_or_else(|| bad("expiry overflows"))?,
        keys,
        threshold: threshold
            .ok_or_else(|| bad("spec needs threshold"))?
            .try_into()
            .map_err(|_| bad("threshold is too large"))?,
        root_keys,
        roles,
        hash: hash.unwrap_or_default(),
    };
    root.validate()?;
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct At(Cell<u64>);
    impl Clock for At {
        fn now_unix(&self) -> Result<u64, PackError> {
            Ok(self.0.get())
        }
    }
    const NOW: u64 = 1_800_000_000;

    fn key() -> (SignKey, Vec<u8>) {
        key_of(Scheme::Hybrid)
    }

    fn key_of(scheme: Scheme) -> (SignKey, Vec<u8>) {
        let k = SignKey::generate(scheme).unwrap();
        let raw = k.verify_key().to_raw_bytes().unwrap();
        (k, raw)
    }

    /// Keys 0..r are root keys, the rest one role each ("r<i>" for "p<i>/").
    fn root_of(version: u64, threshold: u8, root: &[&Vec<u8>], roles: &[&Vec<u8>]) -> Root {
        let mut keys: Vec<Vec<u8>> = root.iter().map(|k| (*k).clone()).collect();
        keys.extend(roles.iter().map(|k| (*k).clone()));
        Root {
            version,
            expires: NOW + 86_400,
            keys,
            threshold,
            root_keys: (0..root.len() as u8).collect(),
            roles: (0..roles.len())
                .map(|i| Role {
                    name: format!("r{i}"),
                    keys: vec![(root.len() + i) as u8],
                    prefixes: vec![format!("p{i}/")],
                })
                .collect(),
            hash: HashSuite::Sha256,
        }
    }

    fn signed(root: Root, by: &[&SignKey]) -> SignedRoot {
        let mut s = SignedRoot::new(root).unwrap();
        for k in by {
            s.add_signature(k).unwrap();
        }
        s
    }

    #[test]
    fn covers_is_exact_or_a_folder() {
        assert!(covers("planes/", "planes/ka"));
        assert!(covers("planes/", "planes/a/b"));
        assert!(!covers("planes/", "planes/"), "a folder is not a pack");
        assert!(!covers("planes/", "planesX"));
        assert!(!covers("planes/", "planes"));
        assert!(!covers("planes/", "other/planes/ka"));
        assert!(covers("cfg.env", "cfg.env"));
        assert!(!covers("cfg.env", "cfg.env2"));
        assert!(!covers("cfg", "cfg/x"));
    }

    #[test]
    fn round_trip_and_canonical() {
        let (a, ra) = key();
        let (_, rr) = key();
        let s = signed(root_of(1, 1, &[&ra], &[&rr]), &[&a]);
        let bytes = s.to_bytes();
        let back = SignedRoot::parse(&bytes).unwrap();
        assert_eq!(back.to_bytes(), bytes);
        back.check_self().unwrap();
        // Any trailing byte, or truncation, is refused.
        let mut long = bytes.clone();
        long.push(0);
        assert!(SignedRoot::parse(&long).is_err());
        assert!(SignedRoot::parse(&bytes[..bytes.len() - 1]).is_err());
        assert!(SignedRoot::parse(b"SPM\x01").is_err());
    }

    #[test]
    fn every_changed_byte_is_refused() {
        let (a, ra) = key();
        let (_, rr) = key();
        let bytes = signed(root_of(1, 1, &[&ra], &[&rr]), &[&a]).to_bytes();
        // Sample positions across header, keys, roles and signature.
        for i in (0..bytes.len()).step_by(97).chain([bytes.len() - 1]) {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            let ok = SignedRoot::parse(&bad).and_then(|r| r.check_self());
            assert!(ok.is_err(), "byte {i} changed but the root passed");
        }
    }

    #[test]
    fn threshold_counts_distinct_root_keys() {
        let (a, ra) = key();
        let (b, rb) = key();
        let (c, rc) = key();
        let (role, rr) = key();
        let root = root_of(1, 2, &[&ra, &rb, &rc], &[&rr]);
        assert!(signed(root.clone(), &[&a]).check_self().is_err());
        // A role key's signature doesn't count towards the root threshold.
        assert!(signed(root.clone(), &[&a, &role]).check_self().is_err());
        signed(root.clone(), &[&a, &c]).check_self().unwrap();
        signed(root.clone(), &[&a, &b, &c]).check_self().unwrap();
        // The same key can't sign twice.
        let mut s = signed(root, &[&a]);
        assert!(s.add_signature(&a).is_err());
    }

    #[test]
    fn a_bad_signature_from_a_counted_key_is_refused() {
        let (a, ra) = key();
        let (b, rb) = key();
        let (_, rr) = key();
        let s = signed(root_of(1, 1, &[&ra, &rb], &[&rr]), &[&a, &b]);
        let mut bytes = s.to_bytes();
        let last = bytes.len() - 10; // inside the last signature
        bytes[last] ^= 1;
        let r = SignedRoot::parse(&bytes).unwrap();
        // One valid signature would meet the threshold, but a forged one
        // from a root key fails closed.
        assert!(r.check_self().is_err());
    }

    #[test]
    fn rotation_needs_both_thresholds_and_the_next_version() {
        let (a, ra) = key();
        let (b, rb) = key();
        let (c, rc) = key();
        let (_, rr) = key();
        let v1 = signed(root_of(1, 2, &[&ra, &rb], &[&rr]), &[&a, &b]);
        // v2 replaces root key b with c.
        let v2_root = root_of(2, 2, &[&ra, &rc], &[&rr]);
        let good = signed(v2_root.clone(), &[&a, &b, &c]);
        v1.check_successor(&good).unwrap();
        // Only the new keys: one old key short.
        let new_only = signed(v2_root.clone(), &[&a, &c]);
        assert!(matches!(
            v1.check_successor(&new_only),
            Err(PackError::Signature(_))
        ));
        // Only the old keys: c (new) hasn't approved.
        let old_only = signed(v2_root.clone(), &[&a, &b]);
        assert!(v1.check_successor(&old_only).is_err());
        // Skipping or repeating a version is refused.
        let v3 = signed(root_of(3, 2, &[&ra, &rc], &[&rr]), &[&a, &b, &c]);
        assert!(matches!(
            v1.check_successor(&v3),
            Err(PackError::Rollback(_))
        ));
        assert!(matches!(
            v1.check_successor(&v1),
            Err(PackError::Rollback(_))
        ));
        // After rotating, the dropped key b alone (with a stolen a) can't
        // approve v3 under v2: it is not one of v2's root keys.
        let thief = signed(root_of(3, 2, &[&ra, &rb], &[&rr]), &[&a, &b]);
        assert!(good.check_successor(&thief).is_err());
    }

    #[test]
    fn roles_choose_the_signers() {
        let (a, ra) = key();
        let (_, r0) = key();
        let (_, r1) = key();
        let s = signed(root_of(1, 1, &[&ra], &[&r0, &r1]), &[&a]);
        let pick = |name: &str| -> Vec<String> {
            s.signers_for(name)
                .iter()
                .map(|(_, r)| r.to_string())
                .collect()
        };
        assert_eq!(pick("p0/x"), ["r0"]);
        assert_eq!(pick("p1/x"), ["r1"]);
        assert!(pick("p2/x").is_empty());
        assert!(pick("p0").is_empty());
        // Root keys never sign manifests.
        assert!(
            s.signers_for("p0/x")
                .iter()
                .all(|(k, _)| { k.to_raw_bytes().unwrap() != ra })
        );
    }

    #[test]
    fn structure_rules() {
        let (_, ra) = key();
        let (_, rr) = key();
        let ok = root_of(1, 1, &[&ra], &[&rr]);
        ok.validate().unwrap();
        let mut r = ok.clone();
        r.threshold = 0;
        assert!(r.validate().is_err());
        let mut r = ok.clone();
        r.threshold = 2;
        assert!(r.validate().is_err(), "threshold above the root keys");
        let mut r = ok.clone();
        r.roles[0].keys = vec![0];
        assert!(r.validate().is_err(), "root key in a role");
        let mut r = ok.clone();
        r.keys.push(ra.clone());
        assert!(r.validate().is_err(), "duplicate key");
        let mut r = ok.clone();
        r.roles[0].prefixes = vec!["../x".into()];
        assert!(r.validate().is_err(), "unsafe prefix");
        let mut r = ok.clone();
        r.roles[0].prefixes = vec![];
        assert!(r.validate().is_err());
        let mut r = ok.clone();
        r.roles.push(r.roles[0].clone());
        assert!(r.validate().is_err(), "duplicate role");
        let mut r = ok.clone();
        r.version = 0;
        assert!(r.validate().is_err());
        let mut r = ok.clone();
        r.root_keys = vec![];
        assert!(r.validate().is_err());
        let mut r = ok.clone();
        r.roles.clear();
        assert!(r.validate().is_err(), "key used by no role");
        let mut r = ok;
        r.keys[1] = vec![0; HYBRID_PUBLIC_BYTES];
        assert!(SignedRoot::new(r).is_err(), "all-zero key");
    }

    #[test]
    fn expiry_and_clock() {
        let (a, ra) = key();
        let (_, rr) = key();
        let s = signed(root_of(1, 1, &[&ra], &[&rr]), &[&a]);
        let clock = At(Cell::new(NOW));
        s.check_current(&clock).unwrap();
        clock.0.set(NOW + 86_400);
        assert!(matches!(
            s.check_current(&clock),
            Err(PackError::Expired(_))
        ));
        clock.0.set(1_000);
        assert!(matches!(
            s.check_current(&clock),
            Err(PackError::Expired(_))
        ));
        let mut far = root_of(1, 1, &[&ra], &[&rr]);
        far.expires = NOW + MAX_ROOT_LIFETIME_SECS + 10;
        let far = signed(far, &[&a]);
        clock.0.set(NOW);
        assert!(far.check_current(&clock).is_err());
    }

    #[test]
    fn spec_builds_a_root() {
        let (_, ra) = key();
        let (_, rb) = key();
        let (_, rp) = key();
        let read = |p: &str| {
            let raw = match p {
                "a.pub" => &ra,
                "b.pub" => &rb,
                "p.pub" => &rp,
                _ => return Err(bad("no such key")),
            };
            VerifyKey::from_raw_bytes(key_scheme(raw)?, raw)
        };
        let spec = "# fleet root\nversion 3\nexpires-in 86400\nthreshold 2\nroot-key b.pub\nroot-key a.pub\n\nrole planes keys p.pub prefixes planes/ extra.env\n";
        let root = root_from_spec(spec, NOW, &read).unwrap();
        assert_eq!(
            (root.version, root.expires, root.threshold),
            (3, NOW + 86_400, 2)
        );
        assert_eq!(root.root_keys, [0, 1]);
        assert_eq!(root.roles[0].prefixes, ["extra.env", "planes/"]);
        for bad_spec in [
            "version 1\nexpires-in 1\nthreshold 1\nroot-key a.pub\nversion 2\nrole r keys p.pub prefixes x/",
            "version 1\nexpires-in 1\nthreshold 1\nroot-key a.pub\nrole r keys p.pub",
            "version 1\nexpires-in 1\nthreshold 2\nroot-key a.pub\nrole r keys p.pub prefixes x/",
            "version 1\nexpires-in 1\nthreshold 1\nroot-key a.pub\nroot-key a.pub\nrole r keys p.pub prefixes x/",
            "version 1\nexpires-in 1\nthreshold 1\nroot-key a.pub\nrole r keys a.pub prefixes x/",
            "version 1\nexpires-in 99999999999\nthreshold 1\nroot-key a.pub\nrole r keys p.pub prefixes x/",
            "version 1\nexpires-in 1\nthreshold 1\nroot-key a.pub\nrole r keys p.pub prefixes x/\nsurprise",
            "version 1\nexpires-in 1\nthreshold 1\nroot-key nope.pub\nrole r keys p.pub prefixes x/",
            "version 0\nexpires-in 1\nthreshold 1\nroot-key a.pub\nrole r keys p.pub prefixes x/",
        ] {
            assert!(root_from_spec(bad_spec, NOW, &read).is_err(), "{bad_spec}");
        }
    }

    #[test]
    fn all_ml_dsa_65_roots_keep_format_1() {
        let (a, ra) = key();
        let (_, rr) = key();
        let root = root_of(1, 1, &[&ra], &[&rr]);
        assert_eq!(root.format(), FORMAT_1);
        let bytes = signed(root, &[&a]).to_bytes();
        assert_eq!(bytes[3], 1);
        // No level bytes: header 4 + 16 + count 1, two keys, threshold and
        // root indices 3, roles (count 1 + "r0" 3 + keys 2 + "p0/" 1 + 4),
        // signature count 1, one signature (key id 32 + 3373).
        assert_eq!(bytes.len(), 21 + 2 * 1984 + 3 + 11 + 1 + 32 + 3373);
    }

    #[test]
    fn ml_dsa_87_roots_are_format_2_and_round_trip() {
        let (a, ra) = key_of(Scheme::Hybrid87);
        let (b, rb) = key();
        let (_, rr) = key_of(Scheme::Hybrid87);
        let root = root_of(1, 2, &[&ra, &rb], &[&rr]);
        assert_eq!(root.format(), FORMAT_2);
        let s = signed(root, &[&a, &b]);
        let bytes = s.to_bytes();
        assert_eq!(bytes[3], 2);
        assert_eq!(bytes[21], LEVEL_87, "first key's level byte");
        let back = SignedRoot::parse(&bytes).unwrap();
        assert_eq!(back.to_bytes(), bytes);
        back.check_self().unwrap();
        let lens: Vec<usize> = back.signatures.iter().map(|(_, s)| s.len()).collect();
        assert!(lens.contains(&4691) && lens.contains(&3373), "{lens:?}");
        for i in (0..bytes.len()).step_by(89).chain([bytes.len() - 1]) {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            let ok = SignedRoot::parse(&bad).and_then(|r| r.check_self());
            assert!(ok.is_err(), "byte {i} changed but the root passed");
        }
    }

    #[test]
    fn rotation_from_ml_dsa_65_to_ml_dsa_87_keys() {
        let (a, ra) = key();
        let (b, rb) = key();
        let (c, rc) = key_of(Scheme::Hybrid87);
        let (d, rd) = key_of(Scheme::Hybrid87);
        let (_, rr) = key();
        let (_, rr87) = key_of(Scheme::Hybrid87);
        let v1 = signed(root_of(1, 2, &[&ra, &rb], &[&rr]), &[&a, &b]);
        let v2 = signed(root_of(2, 2, &[&rc, &rd], &[&rr87]), &[&a, &b, &c, &d]);
        let v2 = SignedRoot::parse(&v2.to_bytes()).unwrap();
        v1.check_successor(&v2).unwrap();
        // The new root keys alone are not enough: the old root must approve.
        let new_only = signed(root_of(2, 2, &[&rc, &rd], &[&rr87]), &[&c, &d]);
        assert!(v1.check_successor(&new_only).is_err());
        // The role key the devices now trust is ML-DSA-87.
        let signers = v2.signers_for("p0/x");
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].0.scheme(), Scheme::Hybrid87);
    }

    #[test]
    fn a_format_1_root_refuses_an_ml_dsa_87_signature() {
        let (_, ra) = key();
        let (_, rr) = key();
        let (k87, _) = key_of(Scheme::Hybrid87);
        let mut s = SignedRoot::new(root_of(1, 1, &[&ra], &[&rr])).unwrap();
        let err = s.add_signature(&k87).unwrap_err().to_string();
        assert!(err.contains("can't carry an ML-DSA-87 signature"), "{err}");
    }

    #[test]
    fn format_2_level_bytes_are_checked() {
        let (a, ra) = key_of(Scheme::Hybrid87);
        let (_, rr) = key();
        let bytes = signed(root_of(1, 1, &[&ra], &[&rr]), &[&a]).to_bytes();
        // Unknown levels for a key.
        for level in [0, 3, 5, 64, 66, 86, 88, 255] {
            let mut bad = bytes.clone();
            bad[21] = level;
            assert!(SignedRoot::parse(&bad).is_err(), "key level {level}");
        }
        // The signature's level byte: after count, the key id.
        let sig_level = bytes.len() - 4691 - 1;
        assert_eq!(bytes[sig_level], LEVEL_87);
        for level in [LEVEL_65, 0, 86] {
            let mut bad = bytes.clone();
            bad[sig_level] = level;
            assert!(SignedRoot::parse(&bad).is_err(), "signature level {level}");
        }
        // Format 2 with only ML-DSA-65 keys is not canonical.
        let (b, rb) = key();
        let f1 = SignedRoot::new(root_of(1, 1, &[&rb], &[&rr]))
            .unwrap()
            .to_bytes();
        let mut f2 = f1[..21].to_vec();
        f2[3] = 2;
        f2.push(LEVEL_65);
        f2.extend_from_slice(&f1[21..21 + 1984]);
        f2.push(LEVEL_65);
        f2.extend_from_slice(&f1[21 + 1984..]);
        let err = SignedRoot::parse(&f2).err().expect("refused").to_string();
        assert!(err.contains("canonical"), "{err}");
        let _ = b;
        // Unknown formats.
        let mut f3 = bytes.clone();
        f3[3] = 3;
        assert!(SignedRoot::parse(&f3).is_err());
    }

    #[test]
    fn mixed_keys_in_a_spec_root() {
        let (_, ra) = key_of(Scheme::Hybrid87);
        let (_, rp) = key();
        let read = |p: &str| -> Result<VerifyKey, PackError> {
            let raw = match p {
                "a.pub" => &ra,
                "p.pub" => &rp,
                _ => return Err(bad("no such key")),
            };
            VerifyKey::from_raw_bytes(key_scheme(raw)?, raw)
        };
        let spec = "version 1
expires-in 86400
threshold 1
hash sha256
root-key a.pub
role planes keys p.pub prefixes planes/
";
        let root = root_from_spec(spec, NOW, &read).unwrap();
        assert_eq!(root.format(), FORMAT_2);
        assert_eq!(root.keys[0].len(), HYBRID_87_PUBLIC_BYTES);
        assert_eq!(root.keys[1].len(), HYBRID_PUBLIC_BYTES);
        assert!(key_scheme(&[0u8; 100]).is_err());
    }

    fn with_hash(mut root: Root, hash: HashSuite) -> Root {
        root.hash = hash;
        root
    }

    #[test]
    fn every_suite_round_trips_with_its_format_and_key_ids() {
        let (a, ra) = key();
        let (_, rr) = key_of(Scheme::Hybrid87);
        for (hash, format) in [
            (HashSuite::Sha256, FORMAT_2),
            (HashSuite::Sha384, FORMAT_3),
            (HashSuite::Sha512, FORMAT_4),
        ] {
            let root = with_hash(root_of(1, 1, &[&ra], &[&rr]), hash);
            assert_eq!(root.format(), format);
            let s = signed(root, &[&a]);
            assert!(
                s.signatures
                    .iter()
                    .all(|(id, _)| id.as_bytes().len() == hash.bytes())
            );
            assert_eq!(s.signatures[0].0, key_id(hash, &ra));
            let bytes = s.to_bytes();
            assert_eq!(bytes[3], format);
            let back = SignedRoot::parse(&bytes).unwrap();
            assert_eq!(back.root.hash, hash);
            assert_eq!(back.to_bytes(), bytes);
            back.check_self().unwrap();
            // Every byte the suite shapes (the header, the signature count,
            // each key id and level byte) and a stride through the key and
            // signature blobs: flipping all ~8 KB under three suites, each
            // flip a full hybrid verify, took minutes in a debug build.
            let mut shaped: Vec<usize> = (0..64).collect();
            let mut at = s.signed.len();
            shaped.push(at);
            at += 1;
            for (id, sig) in &s.signatures {
                let head = id.as_bytes().len() + usize::from(s.root.has_levels());
                shaped.extend(at..at + head);
                at += head + sig.len();
            }
            assert_eq!(at, bytes.len(), "layout walk");
            let stride = (0..bytes.len()).step_by(61).chain([bytes.len() - 1]);
            let mut flips: Vec<usize> = shaped.into_iter().chain(stride).collect();
            flips.sort_unstable();
            flips.dedup();
            for i in flips {
                let mut bad = bytes.clone();
                bad[i] ^= 1;
                let ok = SignedRoot::parse(&bad).and_then(|r| r.check_self());
                assert!(ok.is_err(), "{hash:?} byte {i}");
            }
        }
        // all-ML-DSA-65 keys: format 1 only under SHA-256
        let (_, r65) = key();
        let only65 = |h| with_hash(root_of(1, 1, &[&ra], &[&r65]), h).format();
        assert_eq!(only65(HashSuite::Sha256), FORMAT_1);
        assert_eq!(only65(HashSuite::Sha384), FORMAT_3);
    }

    #[test]
    fn unknown_formats_are_refused() {
        let (a, ra) = key();
        let (_, rr) = key();
        let bytes = signed(root_of(1, 1, &[&ra], &[&rr]), &[&a]).to_bytes();
        for f in [0u8, 5, 9, 255] {
            let mut b = bytes.clone();
            b[3] = f;
            let e = SignedRoot::parse(&b).err().expect("refused").to_string();
            assert!(e.contains("unknown format"), "{f}: {e}");
        }
    }

    #[test]
    fn rotation_can_raise_the_hash_but_never_lower_it() {
        let (a, ra) = key();
        let (_, rr) = key();
        let mk =
            |version, hash| signed(with_hash(root_of(version, 1, &[&ra], &[&rr]), hash), &[&a]);
        for from in [HashSuite::Sha256, HashSuite::Sha384, HashSuite::Sha512] {
            for to in [HashSuite::Sha256, HashSuite::Sha384, HashSuite::Sha512] {
                let r = mk(1, from).check_successor(&mk(2, to));
                if to >= from {
                    r.unwrap_or_else(|e| panic!("{from:?} -> {to:?}: {e}"));
                } else {
                    assert!(
                        matches!(&r, Err(PackError::Rollback(m)) if m.contains("weaker")),
                        "{from:?} -> {to:?}: {r:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn spec_hash_line() {
        let (_, ra) = key();
        let (_, rp) = key();
        let read = |p: &str| {
            let raw = if p == "a.pub" { &ra } else { &rp };
            VerifyKey::from_raw_bytes(key_scheme(raw)?, raw)
        };
        let base = "version 1\nexpires-in 60\nthreshold 1\nroot-key a.pub\nrole r keys p.pub prefixes x/\n";
        // No hash line: SHA-384, the base.
        assert_eq!(
            root_from_spec(base, NOW, &read).unwrap().hash,
            HashSuite::Sha384
        );
        for (line, hash) in [
            ("hash sha256", HashSuite::Sha256),
            ("hash sha384", HashSuite::Sha384),
            ("hash sha512", HashSuite::Sha512),
        ] {
            let root = root_from_spec(&format!("{base}{line}\n"), NOW, &read).unwrap();
            assert_eq!(root.hash, hash);
        }
        for bad_line in [
            "hash",
            "hash sha1",
            "hash SHA384",
            "hash sha384 sha512",
            "hash sha384\nhash sha384",
        ] {
            assert!(
                root_from_spec(&format!("{base}{bad_line}\n"), NOW, &read).is_err(),
                "{bad_line}"
            );
        }
    }

    #[test]
    fn pure_ml_dsa_87_roots_use_level_187_and_round_trip() {
        let (a, ra) = key_of(Scheme::MlDsa87);
        let (b, rb) = key_of(Scheme::MlDsa87);
        let (_, rr) = key_of(Scheme::MlDsa87);
        assert_eq!(ra.len(), 2592);
        let root = root_of(1, 2, &[&ra, &rb], &[&rr]);
        assert_eq!(root.format(), FORMAT_2);
        let s = signed(root, &[&a, &b]);
        let bytes = s.to_bytes();
        assert_eq!(bytes[21], LEVEL_87_PURE, "first key's level byte");
        let back = SignedRoot::parse(&bytes).unwrap();
        assert_eq!(back.to_bytes(), bytes);
        back.check_self().unwrap();
        assert!(back.signatures.iter().all(|(_, s)| s.len() == 4627));
        assert_eq!(back.signers_for("p0/x")[0].0.scheme(), Scheme::MlDsa87);
        for i in (0..bytes.len()).step_by(97).chain([bytes.len() - 1]) {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            let ok = SignedRoot::parse(&bad).and_then(|r| r.check_self());
            assert!(ok.is_err(), "byte {i} changed but the root passed");
        }
        // A key's level byte must match its length: 187 on a hybrid key, or
        // 87 on a pure key, is refused.
        let mut wrong = bytes.clone();
        wrong[21] = LEVEL_87;
        assert!(SignedRoot::parse(&wrong).is_err());
        // Ed25519-only keys never join a root.
        let classic = SignKey::generate(Scheme::Ed25519).unwrap();
        assert!(classic.verify_key().to_raw_bytes().is_none());
        let mut s = SignedRoot::new(root_of(1, 1, &[&ra], &[&rr])).unwrap();
        let err = s.add_signature(&classic).unwrap_err().to_string();
        assert!(err.contains("post-quantum"), "{err}");
        // A format-1 root (all ML-DSA-65) can't carry a pure signature.
        let (_, r65a) = key_of(Scheme::Hybrid);
        let (_, r65b) = key_of(Scheme::Hybrid);
        let mut f1 = SignedRoot::new(root_of(1, 1, &[&r65a], &[&r65b])).unwrap();
        assert_eq!(f1.root.format(), FORMAT_1);
        let err = f1.add_signature(&a).unwrap_err().to_string();
        assert!(err.contains("can't carry"), "{err}");
    }

    #[test]
    fn rotation_from_hybrid_to_pure_ml_dsa_87_keys() {
        let (a, ra) = key_of(Scheme::Hybrid87);
        let (b, rb) = key_of(Scheme::Hybrid87);
        let (c, rc) = key_of(Scheme::MlDsa87);
        let (d, rd) = key_of(Scheme::MlDsa87);
        let (_, rr) = key_of(Scheme::Hybrid87);
        let (_, rrp) = key_of(Scheme::MlDsa87);
        let v1 = signed(root_of(1, 2, &[&ra, &rb], &[&rr]), &[&a, &b]);
        let v2 = signed(root_of(2, 2, &[&rc, &rd], &[&rrp]), &[&a, &b, &c, &d]);
        let v2 = SignedRoot::parse(&v2.to_bytes()).unwrap();
        v1.check_successor(&v2).unwrap();
        let new_only = signed(root_of(2, 2, &[&rc, &rd], &[&rrp]), &[&c, &d]);
        assert!(v1.check_successor(&new_only).is_err());
        let signers = v2.signers_for("p0/x");
        assert_eq!(signers[0].0.scheme(), Scheme::MlDsa87);
    }
}
