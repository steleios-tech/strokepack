//! A/B install: two slots, a trial with a limited number of starts, an
//! explicit commit, and a fallback only to the last committed slot.
//!
//! ```text
//! <slots>/a/pack.bin     the verified pack, still encrypted, byte for byte
//! <slots>/b/pack.bin
//! <slots>/slots.record   the record below
//! <slots>/slots.lock     held while a slot command runs
//! ```
//!
//! ```text
//! "SPA" | format 1 | generation u64 | committed u8 (0 none, 1 A, 2 B)
//!   | floor release u64 | trial u8 (0 none, 1 A, 2 B)
//!   | attempts left u8 | attempts used u8
//!   | slot A, slot B: status u8 (0 empty, 1 installed, 2 failed)
//!       | release u64 | manifest version u64
//!       | SHA-384 of pack.bin (48) | SHA-384 of the unpacked data (48)
//!   | profile u8 (0 dev, 1 keyfile, 2 hardware: see `profile`)
//!   | HMAC-SHA-384 of everything before it (48)
//! ```
//!
//! * **The record is authenticated.** Its MAC key is derived with HKDF-SHA-384
//!   from the device's pack key, so a record can't be forged or edited by
//!   anyone without the key. Anything that doesn't verify, or breaks a rule
//!   below, is refused: never treated as a fresh device (fail closed).
//! * **A slot holds the encrypted pack**, never the plaintext. Every start
//!   re-checks it: its hash, AES-GCM with the key, its release, and the hash
//!   of the plaintext, all against the record.
//! * **Rollback.** The floor is the release of the committed slot. It moves
//!   only at commit, and only up. A pack below it is never installed or run.
//! * **Trial.** An install goes into the slot that is not committed and
//!   becomes a trial with a number of starts. Each start is recorded before
//!   the slot runs, so a crash or hang still uses it up. When the starts run
//!   out, or the trial fails its check, or the caller aborts it, the device
//!   runs the committed slot again. Only a trial that was started can be
//!   committed.
//!
//! The rules are pure functions on `Record` (`install`, `start`, `commit`,
//! `abort`, `trial_failed`); `formal/Formal/Slots.lean` proves them.
//!
//! Copied storage: with the defaults, someone who can write the device's
//! storage can copy back an older, genuine record with its pack files, or a
//! record from another device that shares the pack key. Two options close
//! that (see `binding`): `--device-key` binds the MAC to a secret of this
//! one device, and `--counter` / `--counter-helper` tie `generation` to a
//! monotonic counter (a file, or hardware: TPM NV counter, eMMC RPMB, a
//! secure element), so an older copy is refused as a rollback.

use crate::error::PackError;
use crate::profile::Profile;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 3] = b"SPA";
const FORMAT: u8 = 1;
pub const HASH_BYTES: usize = 48;
const SLOT_BYTES: usize = 1 + 8 + 8 + HASH_BYTES + HASH_BYTES;
const BODY_BYTES: usize = 3 + 1 + 8 + 1 + 8 + 1 + 1 + 1 + 2 * SLOT_BYTES + 1;
pub const RECORD_BYTES: usize = BODY_BYTES + HASH_BYTES;
/// Starts a trial may use: 1 to 10 (`--attempts`, default 3).
pub const MAX_ATTEMPTS: u8 = 10;
pub const DEFAULT_ATTEMPTS: u8 = 3;
/// HKDF labels: this key is used for slot records and nothing else.
const HKDF_SALT: &[u8] = b"strokepack/slots/v1";
const HKDF_INFO: &[u8] = b"slot record mac";
/// With a device key (`--device-key`), the record's MAC key also depends
/// on a secret of this one device: a record copied from another device,
/// even one sharing the pack key, does not verify.
const HKDF_INFO_BOUND: &[u8] = b"slot record mac, device bound";

pub const RECORD_FILE: &str = "slots.record";
pub const LOCK_FILE: &str = "slots.lock";
pub const PACK_FILE: &str = "pack.bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotId {
    A,
    B,
}

impl SlotId {
    fn index(self) -> usize {
        match self {
            SlotId::A => 0,
            SlotId::B => 1,
        }
    }
    fn byte(self) -> u8 {
        self.index() as u8 + 1
    }
    fn from_byte(b: u8) -> Option<Option<SlotId>> {
        match b {
            0 => Some(None),
            1 => Some(Some(SlotId::A)),
            2 => Some(Some(SlotId::B)),
            _ => None,
        }
    }
    pub fn other(self) -> SlotId {
        match self {
            SlotId::A => SlotId::B,
            SlotId::B => SlotId::A,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            SlotId::A => "a",
            SlotId::B => "b",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Empty,
    Installed,
    Failed,
}

impl Status {
    fn byte(self) -> u8 {
        match self {
            Status::Empty => 0,
            Status::Installed => 1,
            Status::Failed => 2,
        }
    }
    fn from_byte(b: u8) -> Option<Status> {
        match b {
            0 => Some(Status::Empty),
            1 => Some(Status::Installed),
            2 => Some(Status::Failed),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Status::Empty => "empty",
            Status::Installed => "installed",
            Status::Failed => "failed",
        }
    }
}

/// What the record knows about one slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub status: Status,
    pub release: u64,
    pub manifest_version: u64,
    pub pack_hash: [u8; HASH_BYTES],
    pub plain_hash: [u8; HASH_BYTES],
}

/// An empty slot: every field zero.
impl Default for SlotInfo {
    fn default() -> Self {
        SlotInfo {
            status: Status::Empty,
            release: 0,
            manifest_version: 0,
            pack_hash: [0; HASH_BYTES],
            plain_hash: [0; HASH_BYTES],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trial {
    pub slot: SlotId,
    pub attempts_left: u8,
    pub attempts_used: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub generation: u64,
    pub committed: Option<SlotId>,
    pub floor: u64,
    pub trial: Option<Trial>,
    pub slots: [SlotInfo; 2],
    /// The binding profile the record was sealed at; it never goes down.
    pub profile: Profile,
}

/// Which slot `start` runs, and whether it is the trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub slot: SlotId,
    pub trial: bool,
}

fn no_slot(why: &str) -> PackError {
    PackError::NoValidSlot(why.into())
}

impl Record {
    pub fn slot(&self, s: SlotId) -> &SlotInfo {
        &self.slots[s.index()]
    }

    fn slot_mut(&mut self, s: SlotId) -> &mut SlotInfo {
        &mut self.slots[s.index()]
    }

    /// The rules every record keeps. `from_bytes` refuses a record that
    /// breaks one, and every transition below keeps them.
    pub fn check(&self) -> Result<(), PackError> {
        let bad = |why: &str| Err(PackError::Format(format!("slot record {why}")));
        for info in &self.slots {
            if info.status == Status::Empty && *info != SlotInfo::default() {
                return bad("has data in an empty slot");
            }
            if info.status != Status::Empty && info.release == 0 {
                return bad("has a slot without a release");
            }
        }
        match self.committed {
            None if self.floor != 0 => return bad("has a floor but no committed slot"),
            Some(c) => {
                let info = self.slot(c);
                if info.status != Status::Installed || info.release != self.floor {
                    return bad("has a committed slot that doesn't match its floor");
                }
            }
            None => {}
        }
        match self.trial {
            None => {}
            Some(t) => {
                let info = self.slot(t.slot);
                if Some(t.slot) == self.committed
                    || info.status != Status::Installed
                    || info.release < self.floor
                    || t.attempts_left as u16 + t.attempts_used as u16 == 0
                    || t.attempts_left as u16 + t.attempts_used as u16 > MAX_ATTEMPTS as u16
                {
                    return bad("has an invalid trial");
                }
            }
        }
        Ok(())
    }

    /// The slot an install writes: never the committed one.
    pub fn install_target(&self) -> SlotId {
        match (self.committed, self.trial) {
            (Some(c), _) => c.other(),
            (None, Some(t)) => t.slot,
            (None, None) => SlotId::A,
        }
    }

    /// A verified pack written into `install_target()` becomes the trial.
    pub fn install(&self, info: SlotInfo, attempts: u8) -> Result<Record, PackError> {
        if !(1..=MAX_ATTEMPTS).contains(&attempts) {
            return Err(PackError::Format(format!(
                "--attempts must be 1 to {MAX_ATTEMPTS}"
            )));
        }
        if info.release < self.floor {
            return Err(PackError::Rollback(format!(
                "release {} is older than the committed release {}",
                info.release, self.floor
            )));
        }
        let target = self.install_target();
        let mut next = *self;
        *next.slot_mut(target) = SlotInfo {
            status: Status::Installed,
            ..info
        };
        next.trial = Some(Trial {
            slot: target,
            attempts_left: attempts,
            attempts_used: 0,
        });
        next.generation = self.generation + 1;
        next.check()?;
        Ok(next)
    }

    /// Chooses the slot to run, and the record to save **before** running it.
    /// A trial with starts left runs (one start used); a trial without any
    /// fails, and the committed slot runs.
    pub fn start(&self) -> Result<(Record, Choice), PackError> {
        let mut next = *self;
        next.generation = self.generation + 1;
        if let Some(t) = self.trial {
            if t.attempts_left > 0 {
                next.trial = Some(Trial {
                    attempts_left: t.attempts_left - 1,
                    attempts_used: t.attempts_used + 1,
                    ..t
                });
                return Ok((
                    next,
                    Choice {
                        slot: t.slot,
                        trial: true,
                    },
                ));
            }
            next = next.trial_failed();
        }
        match next.committed {
            Some(c) => Ok((
                next,
                Choice {
                    slot: c,
                    trial: false,
                },
            )),
            None => Err(no_slot("no committed slot to run")),
        }
    }

    /// The trial failed (its check, its starts, or an abort): its slot is
    /// marked failed; the committed slot and the floor stay as they are.
    pub fn trial_failed(&self) -> Record {
        let mut next = *self;
        if let Some(t) = self.trial {
            next.slot_mut(t.slot).status = Status::Failed;
            next.trial = None;
            next.generation = self.generation + 1;
        }
        next
    }

    /// The caller's health check passed: the trial, if it was started,
    /// becomes the committed slot and its release the floor.
    pub fn commit(&self) -> Result<Record, PackError> {
        let t = self
            .trial
            .ok_or_else(|| PackError::Format("no trial to commit".into()))?;
        if t.attempts_used == 0 {
            return Err(PackError::Format(
                "the trial has not been started: start it before committing".into(),
            ));
        }
        let mut next = *self;
        next.committed = Some(t.slot);
        next.floor = self.floor.max(self.slot(t.slot).release);
        next.trial = None;
        next.generation = self.generation + 1;
        next.check()?;
        Ok(next)
    }

    /// The same record under a new generation: `seal` rewrites a record
    /// with a new MAC key, and the counter then starts from it.
    pub fn resealed(&self) -> Record {
        Record {
            generation: self.generation + 1,
            ..*self
        }
    }

    /// The caller's health check failed: give up the trial now.
    pub fn abort(&self) -> Result<Record, PackError> {
        if self.trial.is_none() {
            return Err(PackError::Format("no trial to abort".into()));
        }
        Ok(self.trial_failed())
    }

    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BODY_BYTES);
        out.extend_from_slice(MAGIC);
        out.push(FORMAT);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.push(self.committed.map_or(0, SlotId::byte));
        out.extend_from_slice(&self.floor.to_be_bytes());
        match self.trial {
            Some(t) => out.extend_from_slice(&[t.slot.byte(), t.attempts_left, t.attempts_used]),
            None => out.extend_from_slice(&[0, 0, 0]),
        }
        for s in &self.slots {
            out.push(s.status.byte());
            out.extend_from_slice(&s.release.to_be_bytes());
            out.extend_from_slice(&s.manifest_version.to_be_bytes());
            out.extend_from_slice(&s.pack_hash);
            out.extend_from_slice(&s.plain_hash);
        }
        out.push(self.profile.byte());
        out
    }

    #[cfg(test)]
    pub fn to_bytes(self, key: &MacKey) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(&key.tag(&out));
        out
    }

    /// The record with its tag from any authenticator (a key-derived MAC, or
    /// one computed in hardware: see `binding`).
    pub fn encode(self, auth: &dyn Authenticator) -> Result<Vec<u8>, PackError> {
        let mut out = self.body();
        let tag = auth.tag(&out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Checks the MAC first (in constant time), then the layout and rules.
    pub fn from_bytes(b: &[u8], key: &dyn Authenticator) -> Result<Record, PackError> {
        let bad = |why: &str| PackError::Format(format!("slot record {why}"));
        if b.len() != RECORD_BYTES {
            return Err(bad("has the wrong length"));
        }
        let (body, tag) = b.split_at(BODY_BYTES);
        if !key.check(body, tag)? {
            return Err(bad("does not verify (wrong key, or changed)"));
        }
        if &body[..3] != MAGIC || body[3] != FORMAT {
            return Err(bad("has an unknown format"));
        }
        let u64_at = |i: usize| u64::from_be_bytes(body[i..i + 8].try_into().expect("8 bytes"));
        let committed = SlotId::from_byte(body[12]).ok_or_else(|| bad("names no slot"))?;
        let trial = match SlotId::from_byte(body[21]).ok_or_else(|| bad("names no slot"))? {
            None if body[22] != 0 || body[23] != 0 => {
                return Err(bad("has attempts without a trial"));
            }
            None => None,
            Some(slot) => Some(Trial {
                slot,
                attempts_left: body[22],
                attempts_used: body[23],
            }),
        };
        let mut slots = [SlotInfo::default(); 2];
        for (i, s) in slots.iter_mut().enumerate() {
            let at = 24 + i * SLOT_BYTES;
            s.status = Status::from_byte(body[at]).ok_or_else(|| bad("has an unknown status"))?;
            s.release = u64_at(at + 1);
            s.manifest_version = u64_at(at + 9);
            s.pack_hash
                .copy_from_slice(&body[at + 17..at + 17 + HASH_BYTES]);
            s.plain_hash
                .copy_from_slice(&body[at + 17 + HASH_BYTES..at + SLOT_BYTES]);
        }
        let profile = Profile::from_byte(body[BODY_BYTES - 1])
            .ok_or_else(|| bad("has an unknown profile"))?;
        let r = Record {
            generation: u64_at(4),
            committed,
            floor: u64_at(13),
            trial,
            slots,
            profile,
        };
        r.check()?;
        Ok(r)
    }
}

/// Makes and checks the 48-byte tag on a device file (slot record, sealed
/// device state, counter file).
pub trait Authenticator {
    /// The tag of `body`. Fails only when it can't be computed (a hardware
    /// key that doesn't answer): never a tag that is wrong.
    fn tag(&self, body: &[u8]) -> Result<[u8; HASH_BYTES], PackError>;

    /// Whether `tag` is the tag of `body`, compared in constant time. An
    /// error means it couldn't be checked: the caller fails closed.
    fn check(&self, body: &[u8], tag: &[u8]) -> Result<bool, PackError> {
        let want = self.tag(body)?;
        Ok(ct_eq(&want, tag))
    }
}

/// Constant-time equality (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    std::hint::black_box(d) == 0
}

/// The record's MAC key: HKDF-SHA-384 (RFC 5869) of the device's pack key.
pub struct MacKey(Zeroizing<[u8; HASH_BYTES]>);

impl Authenticator for MacKey {
    fn tag(&self, body: &[u8]) -> Result<[u8; HASH_BYTES], PackError> {
        Ok(MacKey::tag(self, body))
    }

    fn check(&self, body: &[u8], tag: &[u8]) -> Result<bool, PackError> {
        Ok(self.verify(body, tag))
    }
}

type HmacSha384 = Hmac<Sha384>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_BYTES] {
    let mut m = <HmacSha384 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// HKDF-SHA-384 extract and expand, for an output of at most one block.
fn hkdf_sha384(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; HASH_BYTES]> {
    let prk = Zeroizing::new(hmac(salt, &[ikm]));
    Zeroizing::new(hmac(&prk[..], &[info, &[1u8]]))
}

impl MacKey {
    pub fn derive(pack_key: &[u8; 32]) -> MacKey {
        MacKey(hkdf_sha384(HKDF_SALT, pack_key, HKDF_INFO))
    }

    /// The record's MAC key on a device-bound install: HKDF-SHA-384 of the
    /// pack key and the device key together.
    pub fn derive_bound(pack_key: &[u8; 32], device_key: &[u8; 32]) -> MacKey {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(pack_key);
        ikm[32..].copy_from_slice(device_key);
        MacKey(hkdf_sha384(HKDF_SALT, &ikm[..], HKDF_INFO_BOUND))
    }

    /// A MAC key for another file, with its own labels (domain separation).
    pub fn derive_for(salt: &[u8], ikm: &[u8], info: &[u8]) -> MacKey {
        MacKey(hkdf_sha384(salt, ikm, info))
    }

    pub fn tag(&self, body: &[u8]) -> [u8; HASH_BYTES] {
        hmac(&self.0[..], &[body])
    }

    pub fn verify(&self, body: &[u8], tag: &[u8]) -> bool {
        let mut m = <HmacSha384 as KeyInit>::new_from_slice(&self.0[..]).expect("any key length");
        m.update(body);
        m.verify_slice(tag).is_ok()
    }
}

/// The slots directory: its files, its lock, and durable writes.
pub struct SlotDir {
    dir: PathBuf,
    _lock: fs::File,
}

impl SlotDir {
    /// Opens (creating if needed) the directory and takes its lock. A second
    /// command at the same time is refused, never queued.
    pub fn lock(dir: &Path) -> Result<SlotDir, PackError> {
        fs::create_dir_all(dir)?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))?;
        lock.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => PackError::Io(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another slot command is running on these slots",
            )),
            fs::TryLockError::Error(e) => PackError::Io(e),
        })?;
        Ok(SlotDir {
            dir: dir.to_path_buf(),
            _lock: lock,
        })
    }

    /// Tests only: lock again a folder whose lock this process just released.
    /// On Unix the lock is an `flock` on an open file, and a helper program
    /// that another test thread is starting holds a copy of that open file
    /// from its fork until its exec closes it (close-on-exec). For that short
    /// window the released lock still looks taken, so this waits it out. A
    /// lock that stays taken still fails, after two seconds.
    #[cfg(test)]
    pub fn lock_after_release(dir: &Path) -> Result<SlotDir, PackError> {
        for _ in 0..200 {
            match SlotDir::lock(dir) {
                Err(PackError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                other => return other,
            }
        }
        SlotDir::lock(dir)
    }

    /// True when the record file exists (checked under the lock).
    pub fn has_record(&self) -> bool {
        fs::symlink_metadata(self.dir.join(RECORD_FILE)).is_ok()
    }

    pub fn pack_path(&self, s: SlotId) -> PathBuf {
        self.dir.join(s.name()).join(PACK_FILE)
    }

    /// The record, or a fresh one if the file doesn't exist yet. A missing
    /// record next to a slot that holds a pack is refused: deleting the
    /// record must not reset the floor (fail closed).
    pub fn load(&self, key: &dyn Authenticator) -> Result<Record, PackError> {
        match fs::read(self.dir.join(RECORD_FILE)) {
            Ok(b) => Record::from_bytes(&b, key),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                for s in [SlotId::A, SlotId::B] {
                    if fs::symlink_metadata(self.pack_path(s)).is_ok() {
                        return Err(PackError::Format(format!(
                            "slot record is missing but slot {} holds a pack",
                            s.name()
                        )));
                    }
                }
                Ok(Record::default())
            }
            Err(e) => Err(PackError::Io(e)),
        }
    }

    pub fn save(&self, r: &Record, key: &dyn Authenticator) -> Result<(), PackError> {
        r.check()?;
        write_durable(&self.dir.join(RECORD_FILE), &r.encode(key)?)
    }

    pub fn write_pack(&self, s: SlotId, bytes: &[u8]) -> Result<(), PackError> {
        fs::create_dir_all(self.dir.join(s.name()))?;
        write_durable(&self.pack_path(s), bytes)
    }
}

/// Temp file, flushed to the disk, renamed over the target, and the
/// directory flushed (Unix), so power loss leaves the old file or the new.
pub fn write_durable(path: &Path, data: &[u8]) -> Result<(), PackError> {
    let mut tmp = PathBuf::from(path);
    tmp.set_extension(format!("tmp{}", std::process::id()));
    let result = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        io::Write::write_all(&mut f, data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

#[cfg(unix)]
pub fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => fs::File::open(p)?.sync_all(),
        _ => fs::File::open(".")?.sync_all(),
    }
}

/// Windows can't open a directory to flush it; NTFS journals the rename.
#[cfg(not(unix))]
pub fn sync_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// SHA-384, the hash the record keeps for a pack and for its data.
pub fn sha384(b: &[u8]) -> [u8; HASH_BYTES] {
    use sha2::Digest;
    Sha384::digest(b).into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MacKey {
        MacKey::derive(&[7u8; 32])
    }

    fn info(release: u64) -> SlotInfo {
        SlotInfo {
            status: Status::Installed,
            release,
            manifest_version: release,
            pack_hash: [release as u8; HASH_BYTES],
            plain_hash: [release as u8 + 100; HASH_BYTES],
        }
    }

    /// Installs, starts and commits `release`.
    fn committed(r: &Record, release: u64) -> Record {
        let r = r.install(info(release), 3).unwrap();
        let (r, c) = r.start().unwrap();
        assert!(c.trial);
        r.commit().unwrap()
    }

    #[test]
    fn hkdf_sha384_rfc5869_style_known_answer() {
        // RFC 5869 test case 1 inputs with SHA-384 (one block of output).
        // The answer agrees with OpenSSL (`openssl kdf -keylen 48 -kdfopt
        // digest:SHA384 -kdfopt hexkey:0b..0b -kdfopt hexsalt:000102..0c
        // -kdfopt hexinfo:f0f1..f9 HKDF`) and with Python's `cryptography`.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha384(&salt, &ikm, &info);
        assert_eq!(
            hex(&okm[..]),
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7\
             48b6457763e4f0204fc5d95d1da3e625"
        );
    }

    #[test]
    fn hmac_sha384_rfc4231_case_2() {
        // RFC 4231 test case 2: key "Jefe".
        assert_eq!(
            hex(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
    }

    #[test]
    fn round_trip_and_canonical() {
        let r = committed(&Record::default(), 1);
        let r = r.install(info(2), 3).unwrap();
        let b = r.to_bytes(&key());
        assert_eq!(b.len(), RECORD_BYTES);
        assert_eq!(Record::from_bytes(&b, &key()).unwrap(), r);
        assert_eq!(Record::from_bytes(&b, &key()).unwrap().to_bytes(&key()), b);
    }

    #[test]
    fn every_changed_byte_and_a_wrong_key_are_refused() {
        let r = committed(&Record::default(), 1)
            .install(info(2), 3)
            .unwrap();
        let b = r.to_bytes(&key());
        for i in 0..b.len() {
            let mut c = b.clone();
            c[i] ^= 1;
            assert!(Record::from_bytes(&c, &key()).is_err(), "byte {i}");
        }
        assert!(Record::from_bytes(&b, &MacKey::derive(&[8u8; 32])).is_err());
        assert!(Record::from_bytes(&b[..b.len() - 1], &key()).is_err());
        let mut longer = b.clone();
        longer.push(0);
        assert!(Record::from_bytes(&longer, &key()).is_err());
    }

    #[test]
    fn a_record_that_breaks_a_rule_is_refused_even_with_a_valid_mac() {
        let good = committed(&Record::default(), 2);
        let mut broken = [good; 6];
        broken[0].floor = 1; // floor doesn't match the committed release
        broken[1].committed = None; // floor without a committed slot
        broken[2].trial = Some(Trial {
            slot: SlotId::A, // the committed slot
            attempts_left: 1,
            attempts_used: 0,
        });
        broken[3].slots[1].release = 5; // data in an empty slot
        broken[4].trial = Some(Trial {
            slot: SlotId::B, // an empty slot
            attempts_left: 1,
            attempts_used: 0,
        });
        broken[5].slots[0].status = Status::Failed; // committed but failed
        for (i, r) in broken.iter().enumerate() {
            // MAC over the broken body: only the rules can catch it.
            let mut b = r.body();
            b.extend_from_slice(&key().tag(&b));
            assert!(Record::from_bytes(&b, &key()).is_err(), "case {i}");
        }
    }

    #[test]
    fn install_goes_to_the_slot_that_is_not_committed() {
        let fresh = Record::default();
        assert_eq!(fresh.install_target(), SlotId::A);
        let r = committed(&fresh, 1);
        assert_eq!(r.committed, Some(SlotId::A));
        assert_eq!(r.install_target(), SlotId::B);
        let r = committed(&r, 2);
        assert_eq!((r.committed, r.floor), (Some(SlotId::B), 2));
        assert_eq!(r.install_target(), SlotId::A);
        // a new install replaces a pending trial, never the committed slot
        let r = r.install(info(3), 3).unwrap().install(info(4), 3).unwrap();
        assert_eq!(r.slot(SlotId::B).release, 2);
        assert_eq!(r.slot(SlotId::A).release, 4);
    }

    #[test]
    fn install_refuses_older_releases_and_bad_attempts() {
        let r = committed(&committed(&Record::default(), 1), 5);
        assert!(matches!(r.install(info(4), 3), Err(PackError::Rollback(_))));
        assert!(
            r.install(info(5), 3).is_ok(),
            "the same release may be reinstalled"
        );
        assert!(r.install(info(6), 0).is_err());
        assert!(r.install(info(6), MAX_ATTEMPTS + 1).is_err());
        assert!(r.install(info(6), MAX_ATTEMPTS).is_ok());
    }

    #[test]
    fn a_trial_that_uses_up_its_starts_falls_back() {
        let r = committed(&Record::default(), 1)
            .install(info(2), 2)
            .unwrap();
        let (r, c) = r.start().unwrap();
        assert_eq!(
            c,
            Choice {
                slot: SlotId::B,
                trial: true
            }
        );
        let (r, c) = r.start().unwrap();
        assert_eq!(
            c,
            Choice {
                slot: SlotId::B,
                trial: true
            }
        );
        let (r, c) = r.start().unwrap();
        assert_eq!(
            c,
            Choice {
                slot: SlotId::A,
                trial: false
            }
        );
        assert_eq!(r.trial, None);
        assert_eq!(r.slot(SlotId::B).status, Status::Failed);
        assert_eq!((r.committed, r.floor), (Some(SlotId::A), 1));
        assert!(r.commit().is_err(), "a failed trial can't be committed");
    }

    #[test]
    fn commit_needs_a_started_trial() {
        let r = committed(&Record::default(), 1);
        assert!(r.commit().is_err(), "no trial");
        let r = r.install(info(2), 3).unwrap();
        assert!(r.commit().is_err(), "not started");
        let (r, _) = r.start().unwrap();
        let r = r.commit().unwrap();
        assert_eq!((r.committed, r.floor, r.trial), (Some(SlotId::B), 2, None));
    }

    #[test]
    fn abort_returns_to_the_committed_slot() {
        let r = committed(&Record::default(), 1)
            .install(info(2), 3)
            .unwrap();
        let (r, _) = r.start().unwrap();
        let r = r.abort().unwrap();
        assert_eq!(r.trial, None);
        assert_eq!(r.slot(SlotId::B).status, Status::Failed);
        assert_eq!((r.committed, r.floor), (Some(SlotId::A), 1));
        assert_eq!(
            r.start().unwrap().1,
            Choice {
                slot: SlotId::A,
                trial: false
            }
        );
        assert!(r.abort().is_err(), "nothing left to abort");
    }

    #[test]
    fn a_fresh_device_has_nothing_to_run() {
        assert!(matches!(
            Record::default().start(),
            Err(PackError::NoValidSlot(_))
        ));
        // a first trial that fails leaves nothing to fall back to
        let r = Record::default().install(info(1), 1).unwrap();
        let (r, _) = r.start().unwrap();
        assert!(matches!(r.start(), Err(PackError::NoValidSlot(_))));
    }

    #[test]
    fn the_floor_never_goes_down_and_every_step_keeps_the_rules() {
        let mut r = Record::default();
        let mut floor = 0;
        let mut generation = 0;
        for release in 1..=6u64 {
            r = r.install(info(release), 2).unwrap();
            r.check().unwrap();
            let (n, _) = r.start().unwrap();
            r = if release % 2 == 0 {
                n.abort().unwrap()
            } else {
                n.commit().unwrap()
            };
            r.check().unwrap();
            assert!(r.floor >= floor);
            assert!(r.generation > generation);
            floor = r.floor;
            generation = r.generation;
        }
        assert_eq!(r.floor, 5);
    }

    #[test]
    fn slot_dir_lock_is_exclusive_and_writes_are_durable() {
        let dir = std::env::temp_dir().join(format!("strokepack-slots-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let first = SlotDir::lock(&dir).unwrap();
        assert!(SlotDir::lock(&dir).is_err(), "a second lock is refused");
        assert_eq!(first.load(&key()).unwrap(), Record::default());
        let r = committed(&Record::default(), 1);
        first.save(&r, &key()).unwrap();
        first.write_pack(SlotId::A, b"pack").unwrap();
        assert_eq!(first.load(&key()).unwrap(), r);
        assert_eq!(fs::read(first.pack_path(SlotId::A)).unwrap(), b"pack");
        drop(first);
        assert!(
            SlotDir::lock_after_release(&dir).is_ok(),
            "the lock ends with the command"
        );
        // no temp files left behind
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(names.iter().all(|n| !n.contains("tmp")), "{names:?}");
        // A deleted record is not a fresh device while a slot holds a pack.
        let again = SlotDir::lock_after_release(&dir).unwrap();
        fs::remove_file(dir.join(RECORD_FILE)).unwrap();
        assert!(matches!(again.load(&key()), Err(PackError::Format(_))));
        fs::remove_file(again.pack_path(SlotId::A)).unwrap();
        assert_eq!(again.load(&key()).unwrap(), Record::default());
        // A record that can't be read as a file is an i/o error, not fresh.
        fs::create_dir(dir.join(RECORD_FILE)).unwrap();
        assert!(again.load(&key()).is_err());
        drop(again);
        fs::remove_dir_all(&dir).unwrap();
    }
}
