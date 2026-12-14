//! Device state for manifest updates: what a device must remember between
//! updates so a replayed (older) manifest or a reset clock can't fool it.
//!
//! ```text
//! "SPD" | format | last manifest version u64 BE | time floor u64 BE (Unix s)
//!       | checksum of everything before it
//! ```
//!
//! Format 2 (written now) has a SHA-384 checksum (48 bytes); format 1, from
//! earlier builds, a SHA-256 one (32) and is still read, then rewritten as
//! format 2 on the next save.
//!
//! * **Last manifest version**: the highest version this device accepted.
//!   A manifest with a lower version is refused (rollback).
//! * **Time floor**: the latest trusted time seen. The device's time is the
//!   latest of its clock, the start time it was given (`--start-time`) and
//!   this floor, so a device without a reliable clock (no RTC, reset after
//!   power loss) still can't be shown an expired manifest. Time only moves
//!   forward, which can only expire manifests, never revive one.
//!
//! The checksum detects a damaged file; a damaged file is refused (fail
//! closed), never treated as a fresh device. It is not a secret MAC: anyone
//! who can write the device's storage can reset it, as they could replace the
//! binary itself.
//!
//! **Format 3, sealed** (with `--device-key`, see `binding`):
//!
//! ```text
//! "SPD" | 3 | generation u64 | last manifest version u64 | time floor u64
//!       | profile u8 (0 dev, 1 keyfile, 2 hardware: see `profile`)
//!       | HMAC-SHA-384 of everything before it, keyed from the device key
//! ```
//!
//! Without the device key nobody can write a sealed file that verifies, so
//! the state can't be edited or copied from another device. `generation`
//! goes up on every save; a monotonic counter (`--counter`) then refuses an
//! older copy of this device's own file. A sealed file is never read as a
//! plain one, and with a device key a plain file is refused until `seal`
//! converts it: no silent downgrade either way.

use crate::error::PackError;
use crate::hash::HashSuite;
use crate::manifest::{Clock, MIN_PLAUSIBLE_UNIX};
use crate::profile::Profile;
use crate::slots::{Authenticator, MacKey};
use std::fs;
use std::io;
use std::path::Path;

const MAGIC: &[u8; 3] = b"SPD";
/// The format written, and its checksum.
const FORMAT: u8 = 2;
const SUITE: HashSuite = HashSuite::Sha384;
pub const STATE_BYTES: usize = 3 + 1 + 8 + 8 + 48;
/// Format 1 (SHA-256 checksum), read for files earlier builds wrote.
const FORMAT_1: u8 = 1;
const STATE_1_BYTES: usize = 3 + 1 + 8 + 8 + 32;
/// Format 3: sealed with a key derived from the device key.
pub const SEALED: u8 = 3;
pub const SEALED_BYTES: usize = 3 + 1 + 8 + 8 + 8 + 1 + 48;
const SEAL_SALT: &[u8] = b"strokepack/state/v3";
const SEAL_INFO: &[u8] = b"device state mac";
/// Start times must be before year 10000 (253,402,300,800 s).
pub const MAX_START_TIME: u64 = 253_402_300_800;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceState {
    pub manifest_version: u64,
    pub time_floor: u64,
}

impl DeviceState {
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATE_BYTES);
        out.extend_from_slice(MAGIC);
        out.push(FORMAT);
        out.extend_from_slice(&self.manifest_version.to_be_bytes());
        out.extend_from_slice(&self.time_floor.to_be_bytes());
        let sum = SUITE.digest(&out);
        out.extend_from_slice(sum.as_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, PackError> {
        let bad = |why: &str| PackError::Format(format!("device state file {why}"));
        if b.len() < 4 || &b[..3] != MAGIC {
            return Err(bad("is not a strokepack device state"));
        }
        let (suite, len) = match b[3] {
            FORMAT => (SUITE, STATE_BYTES),
            FORMAT_1 => (HashSuite::Sha256, STATE_1_BYTES),
            SEALED => {
                return Err(bad(
                    "is sealed to a device key: give --device-key (or STROKEPACK_DEVICE_KEY)",
                ));
            }
            _ => return Err(bad("has an unknown format version")),
        };
        if b.len() != len {
            return Err(bad("has the wrong length"));
        }
        let (body, sum) = b.split_at(len - suite.bytes());
        if suite.digest(body).as_bytes() != sum {
            return Err(bad("is damaged (checksum mismatch)"));
        }
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        Ok(Self {
            manifest_version: u64_at(4),
            time_floor: u64_at(12),
        })
    }

    /// The key that seals state files: HKDF-SHA-384 of the device key, with
    /// labels of its own.
    pub fn seal_key(device_key: &[u8; 32]) -> MacKey {
        MacKey::derive_for(SEAL_SALT, device_key, SEAL_INFO)
    }

    pub fn to_sealed_bytes(
        self,
        generation: u64,
        profile: Profile,
        key: &dyn Authenticator,
    ) -> Result<Vec<u8>, PackError> {
        let mut out = Vec::with_capacity(SEALED_BYTES);
        out.extend_from_slice(MAGIC);
        out.push(SEALED);
        out.extend_from_slice(&generation.to_be_bytes());
        out.extend_from_slice(&self.manifest_version.to_be_bytes());
        out.extend_from_slice(&self.time_floor.to_be_bytes());
        out.push(profile.byte());
        let tag = key.tag(&out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// A sealed file: the MAC is checked first, in constant time. A plain
    /// (format 1 or 2) file is refused: `seal` converts it once. Returns the
    /// state, its generation and the profile it was sealed at.
    pub fn from_sealed_bytes(
        b: &[u8],
        key: &dyn Authenticator,
    ) -> Result<(Self, u64, Profile), PackError> {
        let bad = |why: &str| PackError::Format(format!("device state file {why}"));
        if b.len() < 4 || &b[..3] != MAGIC {
            return Err(bad("is not a strokepack device state"));
        }
        if b[3] == FORMAT || b[3] == FORMAT_1 {
            return Err(bad(
                "is not sealed, but a device key was given: run `strokepack seal` once",
            ));
        }
        if b[3] != SEALED {
            return Err(bad("has an unknown format version"));
        }
        if b.len() != SEALED_BYTES {
            return Err(bad("has the wrong length"));
        }
        let (body, tag) = b.split_at(SEALED_BYTES - 48);
        if !key.check(body, tag)? {
            return Err(bad("does not verify (another device's, or changed)"));
        }
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        let profile = Profile::from_byte(b[28]).ok_or_else(|| bad("has an unknown profile"))?;
        Ok((
            Self {
                manifest_version: u64_at(12),
                time_floor: u64_at(20),
            },
            u64_at(4),
            profile,
        ))
    }

    /// Missing file = a fresh device; anything unreadable or damaged fails.
    pub fn load(path: &Path) -> Result<Self, PackError> {
        match fs::read(path) {
            Ok(b) => Self::from_bytes(&b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(PackError::Io(e)),
        }
    }

    /// Temp file, flushed to the disk, then renamed: a crash or power loss
    /// leaves the old state or the new, never half.
    pub fn save(self, path: &Path) -> Result<(), PackError> {
        crate::slots::write_durable(path, &self.to_bytes())
    }

    /// The state after accepting a manifest at time `now`: never lower in
    /// either field.
    pub fn after_accepting(self, manifest_version: u64, now: u64) -> Self {
        Self {
            manifest_version: self.manifest_version.max(manifest_version),
            time_floor: self.time_floor.max(now),
        }
    }
}

/// The device's time: the latest of its clock and the floors it trusts.
pub struct FloorClock<'a> {
    pub clock: &'a dyn Clock,
    pub floor: u64,
}

impl Clock for FloorClock<'_> {
    fn now_unix(&self) -> Result<u64, PackError> {
        Ok(self.clock.now_unix()?.max(self.floor))
    }
}

/// `--start-time`: Unix seconds, `YYYY-MM-DD` (midnight UTC) or
/// `YYYY-MM-DDTHH:MM:SSZ`. Must be a plausible, set time (2026 or later).
pub fn parse_start_time(s: &str) -> Result<u64, String> {
    let t = if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u64>()
            .map_err(|_| "--start-time is too large".to_string())?
    } else {
        parse_iso_utc(s).ok_or_else(|| {
            "--start-time must be Unix seconds, YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ".to_string()
        })?
    };
    if t < MIN_PLAUSIBLE_UNIX {
        return Err("--start-time must be 2026-01-01 or later".into());
    }
    if t >= MAX_START_TIME {
        return Err("--start-time must be before year 10000".into());
    }
    Ok(t)
}

fn digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`), for years 1970-9999.
fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn parse_iso_utc(s: &str) -> Option<u64> {
    let (date, time) = match s.len() {
        10 => (s, None),
        20 if s.as_bytes()[10] == b'T' && s.ends_with('Z') => (&s[..10], Some(&s[11..19])),
        _ => return None,
    };
    let b = date.as_bytes();
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, m, d) = (
        digits(&date[..4])?,
        digits(&date[5..7])?,
        digits(&date[8..10])?,
    );
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    let secs = match time {
        None => 0,
        Some(t) => {
            let tb = t.as_bytes();
            if tb[2] != b':' || tb[5] != b':' {
                return None;
            }
            let (h, mi, se) = (digits(&t[..2])?, digits(&t[3..5])?, digits(&t[6..8])?);
            if h > 23 || mi > 59 || se > 59 {
                return None;
            }
            h * 3600 + mi * 60 + se
        }
    };
    Some(days_from_civil(y, m, d) * 86_400 + secs)
}

/// The floor to use now: the stored one and any start time given.
pub fn floor_of(state: DeviceState, start_time: Option<u64>) -> u64 {
    state.time_floor.max(start_time.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u64);
    impl Clock for Fixed {
        fn now_unix(&self) -> Result<u64, PackError> {
            Ok(self.0)
        }
    }

    const T: u64 = 1_780_000_000; // 2026-05-28

    #[test]
    fn state_round_trips_and_is_canonical() {
        let s = DeviceState {
            manifest_version: 7,
            time_floor: T,
        };
        let b = s.to_bytes();
        assert_eq!(b.len(), STATE_BYTES);
        assert_eq!(DeviceState::from_bytes(&b).unwrap(), s);
        assert_eq!(
            DeviceState::from_bytes(&DeviceState::default().to_bytes()).unwrap(),
            DeviceState::default()
        );
    }

    /// A format-1 file (SHA-256 checksum), as earlier builds wrote it.
    fn format_1(s: DeviceState) -> Vec<u8> {
        let mut out = b"SPD\x01".to_vec();
        out.extend_from_slice(&s.manifest_version.to_be_bytes());
        out.extend_from_slice(&s.time_floor.to_be_bytes());
        let sum = HashSuite::Sha256.digest(&out);
        out.extend_from_slice(sum.as_bytes());
        out
    }

    #[test]
    fn format_1_files_are_still_read_and_saved_as_format_2() {
        let s = DeviceState {
            manifest_version: 9,
            time_floor: T,
        };
        let old = format_1(s);
        assert_eq!(old.len(), STATE_1_BYTES);
        assert_eq!(DeviceState::from_bytes(&old).unwrap(), s);
        let new = DeviceState::from_bytes(&old).unwrap().to_bytes();
        assert_eq!((new[3], new.len()), (FORMAT, STATE_BYTES));
        // damage, and a format byte that names the other layout, are refused
        for i in 0..old.len() {
            let mut bad = old.clone();
            bad[i] ^= 1;
            assert!(DeviceState::from_bytes(&bad).is_err(), "byte {i}");
        }
        let mut relabelled = old.clone();
        relabelled[3] = FORMAT;
        assert!(DeviceState::from_bytes(&relabelled).is_err());
        let mut relabelled = new.clone();
        relabelled[3] = FORMAT_1;
        assert!(DeviceState::from_bytes(&relabelled).is_err());
    }

    #[test]
    fn damaged_or_foreign_state_is_refused() {
        let b = DeviceState {
            manifest_version: 7,
            time_floor: T,
        }
        .to_bytes();
        for i in 0..b.len() {
            let mut bad = b.clone();
            bad[i] ^= 1;
            assert!(DeviceState::from_bytes(&bad).is_err(), "byte {i}");
        }
        assert!(DeviceState::from_bytes(&b[..b.len() - 1]).is_err());
        let mut long = b.clone();
        long.push(0);
        assert!(DeviceState::from_bytes(&long).is_err());
        assert!(DeviceState::from_bytes(b"").is_err());
    }

    #[test]
    fn load_missing_is_fresh_save_is_atomic() {
        let dir = std::env::temp_dir().join(format!("spd-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("device.state");
        let _ = fs::remove_file(&path);
        assert_eq!(DeviceState::load(&path).unwrap(), DeviceState::default());
        let s = DeviceState {
            manifest_version: 3,
            time_floor: T,
        };
        s.save(&path).unwrap();
        assert_eq!(DeviceState::load(&path).unwrap(), s);
        fs::write(&path, b"garbage").unwrap();
        assert!(DeviceState::load(&path).is_err(), "damaged is not fresh");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_only_moves_forward() {
        let s = DeviceState {
            manifest_version: 5,
            time_floor: T,
        };
        assert_eq!(
            s.after_accepting(3, T - 100),
            s,
            "an older version or earlier time never lowers it"
        );
        assert_eq!(
            s.after_accepting(6, T + 5),
            DeviceState {
                manifest_version: 6,
                time_floor: T + 5
            }
        );
    }

    #[test]
    fn floor_clock_takes_the_latest_time() {
        // A clock that reset to 1970 still reads the floor.
        assert_eq!(
            FloorClock {
                clock: &Fixed(0),
                floor: T
            }
            .now_unix()
            .unwrap(),
            T
        );
        // A floor never moves a good clock back.
        assert_eq!(
            FloorClock {
                clock: &Fixed(T + 9),
                floor: T
            }
            .now_unix()
            .unwrap(),
            T + 9
        );
        assert_eq!(floor_of(DeviceState::default(), Some(T)), T);
        assert_eq!(
            floor_of(
                DeviceState {
                    manifest_version: 0,
                    time_floor: T + 1
                },
                Some(T)
            ),
            T + 1
        );
        assert_eq!(floor_of(DeviceState::default(), None), 0);
    }

    #[test]
    fn start_time_formats() {
        assert_eq!(parse_start_time("1780000000"), Ok(1_780_000_000));
        assert_eq!(parse_start_time("2026-01-01"), Ok(MIN_PLAUSIBLE_UNIX));
        assert_eq!(
            parse_start_time("2026-01-01T00:00:01Z"),
            Ok(MIN_PLAUSIBLE_UNIX + 1)
        );
        assert_eq!(parse_start_time("2028-02-29"), Ok(1_835_395_200)); // leap day
        assert_eq!(parse_start_time("2026-12-12T23:59:59Z"), Ok(1_797_119_999));
    }

    #[test]
    fn start_time_rejects_bad_input() {
        for bad in [
            "",
            "2025-12-31",           // before 2026: not a set clock
            "1767225599",           // one second before 2026
            "2026-13-01",           // month
            "2026-02-29",           // not a leap year
            "2026-04-31",           // day
            "2026-1-01",            // shape
            "2026-01-01T24:00:00Z", // hour
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:00", // no Z: no time zones
            "2026-01-01 00:00:00Z",
            "+1780000000",
            "-1",
            "1e9",
            "99999999999999999999999", // overflow
            "253402300800",            // year 10000
            "now",
        ] {
            assert!(parse_start_time(bad).is_err(), "{bad:?}");
        }
    }
}
