//! Device binding: options that tie a device's update state to this one
//! device, and to the newest copy of it.
//!
//! With the defaults, the A/B slot record is authenticated with a key
//! derived from the fleet's pack key, and the device state file has only a
//! checksum. Someone who can write a device's storage can then copy back an
//! older record (with its packs) or state file, or one taken from another
//! device of the same fleet. These options close that:
//!
//! * **`--device-key <file>`** (or `STROKEPACK_DEVICE_KEY`): a random 256-bit
//!   key held by this device only (`strokepack keygen`; never the pack key).
//!   The slot record's MAC key is derived from the pack key *and* the device
//!   key, and the device state file is sealed (format 3, HMAC-SHA-384, see
//!   `device`). A record or state file from another device no longer
//!   verifies, and nobody without the key can edit one.
//! * **`--device-key-helper <program>`**, stronger: the device key lives in
//!   hardware and never leaves it (a TPM 2.0 HMAC key created
//!   non-exportable, or a secure element). strokepack sends each message to
//!   the helper and gets the HMAC-SHA-384 tag back; it never holds the key.
//!   A copy of the device's storage, or one read of its files, gives an
//!   attacker nothing to forge with: only code running on the device, while
//!   it runs, can ask the hardware for tags. The algorithm is the same
//!   HMAC-SHA-384 (CNSA 2.0); what improves is where the key is kept.
//! * **`--counter <file>`** or **`--counter-helper <program>`**: a monotonic
//!   counter for each of the two files (`slots`, `state`). Every save raises
//!   the file's `generation`; the counter is raised to it after the save, and
//!   a file whose generation is below the counter is refused as a rollback.
//!   That stops an older copy of this device's own files. A counter needs a
//!   device key (either kind): without one, a record from another device
//!   could carry any generation.
//!
//! `strokepack seal` converts a device once: it reseals the record and the
//! state file under the device key and sets the counter. `seal
//! --device-key-helper <h> --device-key <old>` moves a device from a key
//! file to hardware. There is no unseal: with a device key, an unsealed file
//! (or one sealed under another key) is refused (no silent downgrade).
//!
//! **Helpers.** Both helpers are given by absolute path and run with fixed
//! arguments, no shell, a 30-second limit, and without strokepack's secrets:
//!
//! ```text
//! <counter helper> read <slots|state>          prints the counter (decimal)
//! <counter helper> advance <slots|state> <n>   raises it to at least n, prints it
//! <key helper> hmac-sha384 <slots|state|counter>
//!     reads the message on stdin, prints its HMAC-SHA-384 under the
//!     hardware key: 96 lowercase hex digits
//! ```
//!
//! Anything else (an exit other than 0, other output, a timeout) fails
//! closed: `rollback_refused` for a counter, `key_missing` for a key.
//! Every message to a key helper starts with `strokepack/device-mac/v1`, the
//! purpose and a zero byte, so a tag made for one file is never valid for
//! another, even if the helper ignores its argument. For the slot record the
//! message is the record's MAC under a key derived from the pack key, so the
//! record stays bound to the fleet's key as well as the hardware.
//!
//! **Which counter.** A counter file kept on the same storage as the record
//! can be copied back with it, so it only helps where that storage is
//! separate (a write-protected or one-time area) and for tests. The real
//! protection is hardware: a TPM 2.0 NV counter, eMMC RPMB or a secure
//! element, reached through `--counter-helper`.
//!
//! **Profiles** (`--profile`, `STROKEPACK_PROFILE`, see `profile`) say
//! which of these a device must use: `hardware` (key helper and counter
//! helper), `keyfile` (any device key and a counter helper) or `dev`
//! (anything). The profile is recorded in the sealed files, so a device
//! sealed at `hardware` refuses a weaker run later.
//!
//! **Order.** A file is written first and the counter raised after it. Power
//! loss in between leaves a file one generation ahead of the counter, which
//! is accepted; the other order could leave a counter ahead of every file
//! and stop the device for good.
//!
//! `formal/Formal/Slots.lean` proves the counter rules: the counter never
//! goes down and equals the record's generation after every command, so an
//! older copy stays refused through any later commands, a deleted record is
//! refused, and power loss between the two writes leaves a working device.

use crate::cipher::{Key, MAX_KEY_FILE_BYTES};
use crate::device::DeviceState;
use crate::error::PackError;
use crate::profile::Profile;
use crate::slots::{self, Authenticator, HASH_BYTES, MacKey, Record, SlotDir};
use std::cell::Cell;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Path of the device key file, when --device-key is not given.
pub const DEVICE_KEY_ENV: &str = "STROKEPACK_DEVICE_KEY";
/// Variables a helper never inherits: strokepack's secrets.
const SECRET_VARS: [&str; 5] = [
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
    DEVICE_KEY_ENV,
];
/// Longest a helper may run.
pub const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
/// Most bytes read from a helper's output (a tag is 96 hex digits).
const HELPER_MAX_OUTPUT: usize = 128;
/// Start of every message sent to a device key helper.
const HW_PREFIX: &[u8] = b"strokepack/device-mac/v1\0";
/// The pack-key MAC under a hardware-bound record (its own labels).
const HW_RECORD_SALT: &[u8] = b"strokepack/slots/v1";
const HW_RECORD_INFO: &[u8] = b"slot record mac, hardware bound";

/// Counter file: "SPC" | 1 | slots u64 | state u64 | HMAC-SHA-384.
const COUNTER_MAGIC: &[u8; 3] = b"SPC";
const COUNTER_FORMAT: u8 = 1;
pub const COUNTER_BYTES: usize = 3 + 1 + 8 + 8 + HASH_BYTES;
const COUNTER_SALT: &[u8] = b"strokepack/counter/v1";
const COUNTER_INFO: &[u8] = b"counter file mac";

/// The two files a counter protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterName {
    Slots,
    State,
}

impl CounterName {
    pub fn name(self) -> &'static str {
        match self {
            CounterName::Slots => "slots",
            CounterName::State => "state",
        }
    }
}

/// What a hardware tag is for (domain separation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Slots,
    State,
    Counter,
}

impl Purpose {
    pub fn name(self) -> &'static str {
        match self {
            Purpose::Slots => "slots",
            Purpose::State => "state",
            Purpose::Counter => "counter",
        }
    }
}

/// A monotonic counter per file. `advance` never lowers a value.
pub trait Counter {
    fn read(&self, which: CounterName) -> Result<u64, PackError>;
    /// Raises the counter to at least `to`; returns the value now held.
    fn advance(&self, which: CounterName, to: u64) -> Result<u64, PackError>;
    /// For logs: "file" or "helper".
    fn kind(&self) -> &'static str;
    /// Kept outside the device's storage (hardware): what the `keyfile` and
    /// `hardware` profiles need.
    fn hardware(&self) -> bool {
        false
    }
}

/// A random 256-bit key of this one device, from a key file.
pub struct DeviceKey(Key);

impl DeviceKey {
    pub fn from_file(path: &str) -> Result<DeviceKey, PackError> {
        let text = read_small(path, MAX_KEY_FILE_BYTES)
            .map_err(|e| PackError::Passphrase(format!("cannot read device key file: {e}")))?;
        let key = Key::from_key_file(&text)
            .map_err(|e| PackError::Passphrase(format!("device key file: {e}")))?;
        Ok(DeviceKey(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

fn read_small(path: &str, limit: usize) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let f = fs::File::open(path)?;
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    f.take(limit as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {limit} bytes"),
        ));
    }
    Ok(buf)
}

/// A helper program, checked: an absolute path (no PATH search) to a
/// regular file.
fn helper_program(program: &str, option: &str) -> Result<PathBuf, PackError> {
    let p = PathBuf::from(program);
    if !p.is_absolute() {
        return Err(PackError::Format(format!(
            "{option} needs an absolute path"
        )));
    }
    match fs::metadata(&p) {
        Ok(m) if m.is_file() => Ok(p),
        Ok(_) => Err(PackError::Format(format!("{option} is not a regular file"))),
        Err(e) => Err(PackError::Io(e)),
    }
}

/// Runs a helper: fixed arguments, `input` on stdin (none when empty), no
/// shell, without strokepack's secrets, stopped at `timeout`, at most
/// `HELPER_MAX_OUTPUT` bytes of output read. The error says why, for the
/// caller to wrap.
fn run_helper(
    program: &Path,
    timeout: Duration,
    args: &[&str],
    input: &[u8],
) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    for var in SECRET_VARS {
        cmd.env_remove(var);
    }
    let mut child = cmd.spawn().map_err(|e| format!("did not start: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // Messages are a few hundred bytes: well within a pipe's buffer.
        let written = stdin.write_all(input);
        drop(stdin);
        if let Err(e) = written {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("did not take its input: {e}"));
        }
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("did not finish within {} s", timeout.as_secs_f32()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(format!("failed: {e}")),
        }
    };
    let mut out = Vec::new();
    if let Some(so) = child.stdout.take() {
        so.take(HELPER_MAX_OUTPUT as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("output unreadable: {e}"))?;
    }
    if !status.success() {
        return Err(format!("exited with {status}"));
    }
    if out.len() > HELPER_MAX_OUTPUT {
        return Err("printed too much".into());
    }
    Ok(out)
}

/// The output without one trailing line ending (`\n` or `\r\n`).
fn one_line(out: &[u8]) -> &[u8] {
    out.strip_suffix(b"\n")
        .map(|t| t.strip_suffix(b"\r").unwrap_or(t))
        .unwrap_or(out)
}

/// One decimal u64, optionally followed by one line ending. Nothing else.
fn parse_counter(out: &[u8]) -> Option<u64> {
    if out.len() > HELPER_MAX_OUTPUT {
        return None;
    }
    let t = one_line(out);
    if t.is_empty() || t.len() > 20 || !t.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(t).ok()?.parse().ok()
}

/// Exactly 96 lowercase hex digits (a 48-byte tag), optionally followed by
/// one line ending.
fn parse_tag(out: &[u8]) -> Option<[u8; HASH_BYTES]> {
    let t = one_line(out);
    if t.len() != 2 * HASH_BYTES {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut tag = [0u8; HASH_BYTES];
    for (i, pair) in t.chunks(2).enumerate() {
        tag[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(tag)
}

/// A device key kept in hardware, reached through a helper program.
#[derive(Clone)]
pub struct HardwareKey {
    program: PathBuf,
    timeout: Duration,
}

impl HardwareKey {
    pub fn new(program: &str) -> Result<HardwareKey, PackError> {
        Ok(HardwareKey {
            program: helper_program(program, "--device-key-helper")?,
            timeout: HELPER_TIMEOUT,
        })
    }

    #[cfg(test)]
    fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// The message the helper is given: prefix, purpose, zero, payload.
    pub fn message(purpose: Purpose, payload: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(HW_PREFIX.len() + 8 + payload.len());
        m.extend_from_slice(HW_PREFIX);
        m.extend_from_slice(purpose.name().as_bytes());
        m.push(0);
        m.extend_from_slice(payload);
        m
    }

    /// The hardware's HMAC-SHA-384 of `payload` for `purpose`.
    pub fn mac(&self, purpose: Purpose, payload: &[u8]) -> Result<[u8; HASH_BYTES], PackError> {
        let fail = |why: String| PackError::Passphrase(format!("device key helper {why}"));
        let out = run_helper(
            &self.program,
            self.timeout,
            &["hmac-sha384", purpose.name()],
            &Self::message(purpose, payload),
        )
        .map_err(fail)?;
        parse_tag(&out).ok_or_else(|| fail("did not print 96 lowercase hex digits".into()))
    }
}

/// A tag made by the hardware key. `inner`, for the slot record, is a MAC
/// under a key derived from the pack key: the hardware then tags that MAC,
/// so the record is bound to both.
pub struct HardwareMac {
    key: HardwareKey,
    purpose: Purpose,
    inner: Option<MacKey>,
}

impl Authenticator for HardwareMac {
    fn tag(&self, body: &[u8]) -> Result<[u8; HASH_BYTES], PackError> {
        match &self.inner {
            Some(k) => self.key.mac(self.purpose, &k.tag(body)),
            None => self.key.mac(self.purpose, body),
        }
    }
}

/// The device's own secret: a key file, or a key in hardware.
pub enum DeviceSecret {
    KeyFile(DeviceKey),
    Hardware(HardwareKey),
}

impl DeviceSecret {
    /// For logs: "device_key" or "hardware_key".
    pub fn kind(&self) -> &'static str {
        match self {
            DeviceSecret::KeyFile(_) => "device_key",
            DeviceSecret::Hardware(_) => "hardware_key",
        }
    }

    /// The slot record's authenticator: bound to the pack key and this
    /// device.
    pub fn record_auth(&self, pack_key: &Key) -> Box<dyn Authenticator> {
        match self {
            DeviceSecret::KeyFile(d) => {
                Box::new(MacKey::derive_bound(pack_key.as_bytes(), d.as_bytes()))
            }
            DeviceSecret::Hardware(h) => Box::new(HardwareMac {
                key: h.clone(),
                purpose: Purpose::Slots,
                inner: Some(MacKey::derive_for(
                    HW_RECORD_SALT,
                    pack_key.as_bytes(),
                    HW_RECORD_INFO,
                )),
            }),
        }
    }

    /// The sealed device state's authenticator.
    pub fn state_auth(&self) -> Box<dyn Authenticator> {
        match self {
            DeviceSecret::KeyFile(d) => Box::new(DeviceState::seal_key(d.as_bytes())),
            DeviceSecret::Hardware(h) => Box::new(HardwareMac {
                key: h.clone(),
                purpose: Purpose::State,
                inner: None,
            }),
        }
    }

    /// The counter file's authenticator.
    pub fn counter_auth(&self) -> Box<dyn Authenticator> {
        match self {
            DeviceSecret::KeyFile(d) => {
                Box::new(MacKey::derive_for(COUNTER_SALT, d.as_bytes(), COUNTER_INFO))
            }
            DeviceSecret::Hardware(h) => Box::new(HardwareMac {
                key: h.clone(),
                purpose: Purpose::Counter,
                inner: None,
            }),
        }
    }
}

/// A counter file, authenticated under the device secret. See the module
/// notes: on shared storage it can be copied back.
pub struct FileCounter {
    path: PathBuf,
    auth: Box<dyn Authenticator>,
}

impl FileCounter {
    pub fn new(path: &Path, device: &DeviceSecret) -> FileCounter {
        FileCounter {
            path: path.to_path_buf(),
            auth: device.counter_auth(),
        }
    }

    fn encode(&self, v: [u64; 2]) -> Result<Vec<u8>, PackError> {
        let mut out = Vec::with_capacity(COUNTER_BYTES);
        out.extend_from_slice(COUNTER_MAGIC);
        out.push(COUNTER_FORMAT);
        out.extend_from_slice(&v[0].to_be_bytes());
        out.extend_from_slice(&v[1].to_be_bytes());
        let tag = self.auth.tag(&out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decode(&self, b: &[u8]) -> Result<[u64; 2], PackError> {
        let bad = |why: &str| PackError::Format(format!("counter file {why}"));
        if b.len() != COUNTER_BYTES {
            return Err(bad("has the wrong length"));
        }
        let (body, tag) = b.split_at(COUNTER_BYTES - HASH_BYTES);
        if !self.auth.check(body, tag)? {
            return Err(bad("does not verify (another device's, or changed)"));
        }
        if &body[..3] != COUNTER_MAGIC || body[3] != COUNTER_FORMAT {
            return Err(bad("has an unknown format"));
        }
        let u64_at = |i: usize| u64::from_be_bytes(body[i..i + 8].try_into().expect("8 bytes"));
        Ok([u64_at(4), u64_at(12)])
    }

    /// Both values. A missing file is refused: deleting it must not reset
    /// the counter. Only `seal` creates it (`create_if_missing`).
    fn values(&self) -> Result<[u64; 2], PackError> {
        match fs::read(&self.path) {
            Ok(b) => self.decode(&b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(PackError::Rollback(
                "counter file is missing: `strokepack seal --counter` creates it once".into(),
            )),
            Err(e) => Err(PackError::Io(e)),
        }
    }

    /// `seal` only: creates the file at zero if it doesn't exist. Returns
    /// true when it was created.
    pub fn create_if_missing(&self) -> Result<bool, PackError> {
        if fs::symlink_metadata(&self.path).is_ok() {
            return Ok(false);
        }
        slots::write_durable(&self.path, &self.encode([0, 0])?)?;
        Ok(true)
    }

    /// `seal` moving a device to a new secret: a file that verifies only
    /// under `old` is rewritten, same values, under this one. Returns true
    /// when it was rewritten. A file neither verifies under is refused.
    pub fn reseal_from(&self, old: &FileCounter) -> Result<bool, PackError> {
        if fs::symlink_metadata(&self.path).is_err() || self.values().is_ok() {
            return Ok(false);
        }
        let v = old.values()?;
        slots::write_durable(&self.path, &self.encode(v)?)?;
        Ok(true)
    }
}

fn index(which: CounterName) -> usize {
    match which {
        CounterName::Slots => 0,
        CounterName::State => 1,
    }
}

impl Counter for FileCounter {
    fn read(&self, which: CounterName) -> Result<u64, PackError> {
        Ok(self.values()?[index(which)])
    }

    fn advance(&self, which: CounterName, to: u64) -> Result<u64, PackError> {
        let mut v = self.values()?;
        let i = index(which);
        if v[i] < to {
            v[i] = to;
            slots::write_durable(&self.path, &self.encode(v)?)?;
        }
        Ok(v[i])
    }

    fn kind(&self) -> &'static str {
        "file"
    }
}

/// A counter kept by an external program (TPM, RPMB, secure element).
pub struct HelperCounter {
    program: PathBuf,
    timeout: Duration,
}

impl HelperCounter {
    pub fn new(program: &str) -> Result<HelperCounter, PackError> {
        Ok(HelperCounter {
            program: helper_program(program, "--counter-helper")?,
            timeout: HELPER_TIMEOUT,
        })
    }

    #[cfg(test)]
    fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    fn run(&self, args: &[&str]) -> Result<u64, PackError> {
        let fail = |why: String| PackError::Rollback(format!("counter helper {why}"));
        let out = run_helper(&self.program, self.timeout, args, &[]).map_err(fail)?;
        parse_counter(&out).ok_or_else(|| fail("did not print one decimal number".into()))
    }
}

impl Counter for HelperCounter {
    fn read(&self, which: CounterName) -> Result<u64, PackError> {
        self.run(&["read", which.name()])
    }

    fn advance(&self, which: CounterName, to: u64) -> Result<u64, PackError> {
        let now = self.run(&["advance", which.name(), &to.to_string()])?;
        if now < to {
            return Err(PackError::Rollback(format!(
                "counter helper left {} at {now}, below {to}",
                which.name()
            )));
        }
        Ok(now)
    }

    fn kind(&self) -> &'static str {
        "helper"
    }

    fn hardware(&self) -> bool {
        true
    }
}

/// What this run binds to: nothing (the defaults), a device secret, and
/// optionally a counter.
#[derive(Default)]
pub struct Binding {
    device: Option<DeviceSecret>,
    counter: Option<Box<dyn Counter>>,
    /// The profile this run must meet: the declared one, raised to what the
    /// loaded files carry. Saves write it.
    profile: Cell<Profile>,
}

impl Binding {
    /// From the options. A counter without a device secret is refused, and
    /// so is a device key file equal to the pack key (it would bind nothing).
    pub fn new(
        device: Option<DeviceSecret>,
        counter: Option<Box<dyn Counter>>,
        pack_key: Option<&Key>,
        profile: Profile,
    ) -> Result<Binding, PackError> {
        if counter.is_some() && device.is_none() {
            return Err(PackError::Passphrase(format!(
                "--counter and --counter-helper need a device key: --device-key, \
                 --device-key-helper or {DEVICE_KEY_ENV}"
            )));
        }
        if let (Some(DeviceSecret::KeyFile(d)), Some(p)) = (&device, pack_key)
            && d.as_bytes() == p.as_bytes()
        {
            return Err(PackError::Passphrase(
                "the device key must not be the pack key: make one with `strokepack keygen`".into(),
            ));
        }
        let b = Binding {
            device,
            counter,
            profile: Cell::new(Profile::Dev),
        };
        b.raise(profile, "this run declares")?;
        Ok(b)
    }

    /// Whether this run's options meet `p`.
    pub fn meets(&self, p: Profile) -> bool {
        let hw_counter = self.counter.as_ref().is_some_and(|c| c.hardware());
        match p {
            Profile::Dev => true,
            Profile::KeyFile => self.device.is_some() && hw_counter,
            Profile::Hardware => {
                matches!(self.device, Some(DeviceSecret::Hardware(_))) && hw_counter
            }
        }
    }

    /// The profile this run must meet from now on: raised to `p`, never
    /// lowered. Refused (`key_missing`) when the options don't meet it.
    pub fn raise(&self, p: Profile, source: &str) -> Result<(), PackError> {
        let want = self.profile.get().max(p);
        if !self.meets(want) {
            return Err(PackError::Passphrase(format!(
                "{source} profile {want}, which needs {}; this run binds with {}",
                want.needs(),
                self.mode()
            )));
        }
        self.profile.set(want);
        Ok(())
    }

    pub fn profile(&self) -> Profile {
        self.profile.get()
    }

    pub fn is_bound(&self) -> bool {
        self.device.is_some()
    }

    pub fn device(&self) -> Option<&DeviceSecret> {
        self.device.as_ref()
    }

    #[cfg(test)]
    pub fn counter(&self) -> Option<&dyn Counter> {
        self.counter.as_deref()
    }

    /// For logs: "none", "device_key" or "hardware_key", with "+file" or
    /// "+helper" for a counter.
    pub fn mode(&self) -> String {
        match (&self.device, &self.counter) {
            (None, _) => "none".into(),
            (Some(d), None) => d.kind().into(),
            (Some(d), Some(c)) => format!("{}+{}", d.kind(), c.kind()),
        }
    }

    /// The slot record's authenticator under this binding.
    pub fn record_auth(&self, pack_key: &Key) -> Box<dyn Authenticator> {
        match &self.device {
            Some(d) => d.record_auth(pack_key),
            None => Box::new(MacKey::derive(pack_key.as_bytes())),
        }
    }

    /// A file's generation must not be below its counter.
    pub fn check(&self, which: CounterName, generation: u64) -> Result<(), PackError> {
        if let Some(c) = &self.counter {
            let floor = c.read(which)?;
            if generation < floor {
                return Err(PackError::Rollback(format!(
                    "{} generation {generation} is below the counter {floor} (an older copy)",
                    which.name()
                )));
            }
        }
        Ok(())
    }

    /// After a file was saved at `generation`: raise its counter.
    pub fn advance(&self, which: CounterName, generation: u64) -> Result<(), PackError> {
        if let Some(c) = &self.counter {
            c.advance(which, generation)?;
        }
        Ok(())
    }

    /// The device state and its generation (0 for an unsealed file or a
    /// fresh device). With a device secret the file must be sealed under
    /// it; with a counter, a missing file is a fresh device only while the
    /// counter is still 0.
    pub fn load_state(&self, path: &Path) -> Result<(DeviceState, u64), PackError> {
        let Some(d) = &self.device else {
            return Ok((DeviceState::load(path)?, 0));
        };
        let (state, generation, profile) = match fs::read(path) {
            Ok(b) => DeviceState::from_sealed_bytes(&b, d.state_auth().as_ref())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                (DeviceState::default(), 0, Profile::Dev)
            }
            Err(e) => return Err(PackError::Io(e)),
        };
        self.raise(profile, "the device state is sealed at")?;
        self.check(CounterName::State, generation)?;
        Ok((state, generation))
    }

    /// Saves the state after one loaded at `generation`; returns the new
    /// generation (0 when unsealed).
    pub fn save_state(
        &self,
        path: &Path,
        state: DeviceState,
        generation: u64,
    ) -> Result<u64, PackError> {
        let Some(d) = &self.device else {
            state.save(path)?;
            return Ok(0);
        };
        let next = generation
            .checked_add(1)
            .ok_or_else(|| PackError::Format("device state generation overflow".into()))?;
        let bytes = state.to_sealed_bytes(next, self.profile(), d.state_auth().as_ref())?;
        slots::write_durable(path, &bytes)?;
        self.advance(CounterName::State, next)?;
        Ok(next)
    }
}

/// The slot record under a binding: every load is checked against the
/// counter, every save raises it.
pub struct Records<'a> {
    pub dir: SlotDir,
    auth: Box<dyn Authenticator>,
    binding: &'a Binding,
}

impl<'a> Records<'a> {
    pub fn new(dir: SlotDir, pack_key: &Key, binding: &'a Binding) -> Records<'a> {
        Records {
            auth: binding.record_auth(pack_key),
            dir,
            binding,
        }
    }

    /// The record (or a fresh one). On a bound device, a record that
    /// verifies only under the unbound key is refused with a hint to `seal`.
    pub fn load(&self, pack_key: &Key) -> Result<Record, PackError> {
        let r = match self.dir.load(self.auth.as_ref()) {
            Ok(r) => r,
            Err(e @ PackError::Format(_)) if self.binding.is_bound() => {
                if self.dir.load(&MacKey::derive(pack_key.as_bytes())).is_ok() {
                    return Err(PackError::Format(
                        "slot record is not sealed to this device: run `strokepack seal` once"
                            .into(),
                    ));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.binding
            .raise(r.profile, "the slot record is sealed at")?;
        self.binding.check(CounterName::Slots, r.generation)?;
        Ok(r)
    }

    /// Saves `r` at this run's profile (never below what was loaded).
    pub fn save(&self, r: &Record) -> Result<(), PackError> {
        let r = Record {
            profile: self.binding.profile(),
            ..*r
        };
        self.dir.save(&r, self.auth.as_ref())?;
        self.binding.advance(CounterName::Slots, r.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A counter in memory, for the rules; `.1` makes it count as hardware
    /// (what the `keyfile` and `hardware` profiles need).
    #[derive(Default)]
    struct MemCounter(RefCell<[u64; 2]>, bool);

    fn hw_counter() -> Box<dyn Counter> {
        Box::new(MemCounter(RefCell::default(), true))
    }

    impl Counter for MemCounter {
        fn read(&self, w: CounterName) -> Result<u64, PackError> {
            Ok(self.0.borrow()[index(w)])
        }
        fn advance(&self, w: CounterName, to: u64) -> Result<u64, PackError> {
            let mut v = self.0.borrow_mut();
            v[index(w)] = v[index(w)].max(to);
            Ok(v[index(w)])
        }
        fn kind(&self) -> &'static str {
            "memory"
        }
        fn hardware(&self) -> bool {
            self.1
        }
    }

    fn key(b: u8) -> Key {
        Key::from_key_file(format!("{:02x}", b).repeat(32).as_bytes()).unwrap()
    }

    fn dkey(b: u8) -> DeviceKey {
        DeviceKey(key(b))
    }

    fn device(b: u8) -> DeviceSecret {
        DeviceSecret::KeyFile(dkey(b))
    }

    fn scratch(tag: &str) -> PathBuf {
        // Letters and digits only: the path goes into helper scripts.
        let thread: String = format!("{:?}", std::thread::current().id())
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let d = std::env::temp_dir().join(format!(
            "strokepack-binding-{tag}-{}-{thread}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn state(v: u64) -> DeviceState {
        DeviceState {
            manifest_version: v,
            time_floor: 1_800_000_000 + v,
        }
    }

    #[test]
    fn counter_needs_a_device_key() {
        let e = Binding::new(
            None,
            Some(Box::new(MemCounter::default())),
            None,
            Profile::Dev,
        )
        .err()
        .unwrap();
        assert_eq!(e.exit_code().1, "key_missing");
        assert!(
            Binding::new(
                Some(device(1)),
                Some(Box::new(MemCounter::default())),
                None,
                Profile::Dev
            )
            .is_ok()
        );
    }

    #[test]
    fn device_key_must_differ_from_the_pack_key() {
        let e = Binding::new(Some(device(5)), None, Some(&key(5)), Profile::Dev)
            .err()
            .unwrap();
        assert!(e.to_string().contains("must not be the pack key"));
        assert!(Binding::new(Some(device(5)), None, Some(&key(6)), Profile::Dev).is_ok());
    }

    #[test]
    fn bound_record_macs_depend_on_the_device() {
        let pack = key(9);
        let a = Binding::new(Some(device(1)), None, None, Profile::Dev).unwrap();
        let b = Binding::new(Some(device(2)), None, None, Profile::Dev).unwrap();
        let none = Binding::default();
        let r = Record::default().resealed();
        let bytes = r.encode(a.record_auth(&pack).as_ref()).unwrap();
        assert_eq!(
            Record::from_bytes(&bytes, a.record_auth(&pack).as_ref()).unwrap(),
            r
        );
        for other in [&b, &none] {
            let e = Record::from_bytes(&bytes, other.record_auth(&pack).as_ref()).unwrap_err();
            assert_eq!(e.exit_code().1, "auth_failed");
        }
        // The bound key is not the unbound one, nor the state-seal key.
        let tag = |auth: Box<dyn Authenticator>| auth.tag(b"x").unwrap();
        assert_ne!(tag(a.record_auth(&pack)), tag(none.record_auth(&pack)));
        assert_ne!(tag(a.record_auth(&pack)), tag(device(1).state_auth()));
        assert_ne!(tag(device(1).state_auth()), tag(device(1).counter_auth()));
    }

    #[test]
    fn sealed_state_round_trip_and_generations() {
        let dir = scratch("state");
        let p = dir.join("device.state");
        let bind = Binding::new(
            Some(device(3)),
            Some(Box::new(MemCounter::default())),
            None,
            Profile::Dev,
        )
        .unwrap();
        // Fresh device: default state, generation 0.
        assert_eq!(bind.load_state(&p).unwrap(), (DeviceState::default(), 0));
        let g1 = bind.save_state(&p, state(1), 0).unwrap();
        let g2 = bind.save_state(&p, state(2), g1).unwrap();
        assert_eq!((g1, g2), (1, 2));
        assert_eq!(bind.load_state(&p).unwrap(), (state(2), 2));
        assert_eq!(bind.counter().unwrap().read(CounterName::State).unwrap(), 2);
        assert_eq!(bind.counter().unwrap().read(CounterName::Slots).unwrap(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn older_copy_of_own_state_is_refused_with_a_counter() {
        let dir = scratch("older");
        let p = dir.join("device.state");
        let bind = Binding::new(
            Some(device(3)),
            Some(Box::new(MemCounter::default())),
            None,
            Profile::Dev,
        )
        .unwrap();
        bind.save_state(&p, state(1), 0).unwrap();
        let old = fs::read(&p).unwrap();
        bind.save_state(&p, state(2), 1).unwrap();
        fs::write(&p, &old).unwrap();
        let e = bind.load_state(&p).unwrap_err();
        assert_eq!(e.exit_code().1, "rollback_refused");
        // Deleting the file doesn't reset it either.
        fs::remove_file(&p).unwrap();
        assert_eq!(
            bind.load_state(&p).unwrap_err().exit_code().1,
            "rollback_refused"
        );
        // Without a counter, the older copy is accepted (the documented limit).
        let no_counter = Binding::new(Some(device(3)), None, None, Profile::Dev).unwrap();
        fs::write(&p, &old).unwrap();
        assert_eq!(no_counter.load_state(&p).unwrap().0, state(1));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn another_devices_state_is_refused() {
        let dir = scratch("other");
        let p = dir.join("device.state");
        let a = Binding::new(Some(device(1)), None, None, Profile::Dev).unwrap();
        let b = Binding::new(Some(device(2)), None, None, Profile::Dev).unwrap();
        a.save_state(&p, state(7), 0).unwrap();
        assert_eq!(b.load_state(&p).unwrap_err().exit_code().1, "auth_failed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plain_and_sealed_never_mix() {
        let dir = scratch("mix");
        let p = dir.join("device.state");
        let bound = Binding::new(Some(device(1)), None, None, Profile::Dev).unwrap();
        let plain = Binding::default();
        // A plain file on a bound device: refused, with the hint to seal.
        plain.save_state(&p, state(4), 0).unwrap();
        let e = bound.load_state(&p).unwrap_err();
        assert!(e.to_string().contains("strokepack seal"), "{e}");
        // A sealed file without the device key: refused, never read as plain.
        bound.save_state(&p, state(4), 0).unwrap();
        let e = plain.load_state(&p).unwrap_err();
        assert!(e.to_string().contains("sealed"), "{e}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_sealed_byte_is_covered() {
        let k = DeviceState::seal_key(dkey(1).as_bytes());
        let good = state(3).to_sealed_bytes(9, Profile::Dev, &k).unwrap();
        assert_eq!(good.len(), crate::device::SEALED_BYTES);
        assert_eq!(
            DeviceState::from_sealed_bytes(&good, &k).unwrap(),
            (state(3), 9, Profile::Dev)
        );
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 1;
            assert!(DeviceState::from_sealed_bytes(&b, &k).is_err(), "byte {i}");
        }
        for n in [0, 3, good.len() - 1, good.len() + 1] {
            let mut b = good.clone();
            b.resize(n, 0);
            assert!(
                DeviceState::from_sealed_bytes(&b, &k).is_err(),
                "length {n}"
            );
        }
    }

    #[test]
    fn file_counter_rules() {
        let dir = scratch("counter");
        let p = dir.join("device.counter");
        let c = FileCounter::new(&p, &device(1));
        // Missing: refused (deleting it must not reset it).
        assert_eq!(
            c.read(CounterName::Slots).unwrap_err().exit_code().1,
            "rollback_refused"
        );
        assert!(c.create_if_missing().unwrap());
        assert!(!c.create_if_missing().unwrap());
        assert_eq!(c.advance(CounterName::Slots, 5).unwrap(), 5);
        // Never lowered.
        assert_eq!(c.advance(CounterName::Slots, 2).unwrap(), 5);
        assert_eq!(c.advance(CounterName::State, 3).unwrap(), 3);
        assert_eq!(
            (
                c.read(CounterName::Slots).unwrap(),
                c.read(CounterName::State).unwrap()
            ),
            (5, 3)
        );
        // Another device's key, or an edit: refused.
        let other = FileCounter::new(&p, &device(2));
        assert_eq!(
            other.read(CounterName::Slots).unwrap_err().exit_code().1,
            "auth_failed"
        );
        let mut b = fs::read(&p).unwrap();
        b[11] ^= 1;
        fs::write(&p, &b).unwrap();
        assert_eq!(
            c.read(CounterName::Slots).unwrap_err().exit_code().1,
            "auth_failed"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn helper_output_is_strict() {
        for good in [&b"0"[..], b"7\n", b"42\r\n", b"18446744073709551615"] {
            assert!(parse_counter(good).is_some(), "{good:?}");
        }
        for bad in [
            &b""[..],
            b"\n",
            b" 7",
            b"7 ",
            b"-1",
            b"+1",
            b"0x10",
            b"7\n\n",
            b"18446744073709551616",
            b"1.0",
        ] {
            assert!(parse_counter(bad).is_none(), "{bad:?}");
        }
        assert!(parse_counter(&[b'1'; 65]).is_none());
    }

    #[test]
    fn helper_must_be_an_absolute_regular_file() {
        assert!(HelperCounter::new("counter.sh").is_err());
        let dir = scratch("helper");
        assert!(HelperCounter::new(dir.to_str().unwrap()).is_err());
        assert!(HelperCounter::new(dir.join("missing").to_str().unwrap()).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Makes a script runnable. Another process writes the final copy: while this
    /// one holds a script open for writing, a test on another thread can start a
    /// program that inherits the open file, and Linux then refuses to run the
    /// script ("Text file busy").
    fn make_executable(p: &Path) {
        #[cfg(unix)]
        {
            let copy = r#"cp "$1" "$1.new" && chmod 700 "$1.new" && mv "$1.new" "$1""#;
            let done = Command::new("sh").args(["-c", copy, "sh"]).arg(p).status();
            assert!(done.unwrap().success(), "{}", p.display());
        }
        let _ = p;
    }

    /// Writes a helper script for this platform: `sh` is the POSIX shell
    /// body, `cmd` the Windows batch body.
    fn script(dir: &Path, name: &str, sh: &str, cmd: &str) -> PathBuf {
        if cfg!(windows) {
            let p = dir.join(format!("{name}.cmd"));
            fs::write(
                &p,
                format!("@echo off\r\n{}\r\n", cmd.replace('\n', "\r\n")),
            )
            .unwrap();
            p
        } else {
            let p = dir.join(format!("{name}.sh"));
            fs::write(&p, format!("#!/bin/sh\n{sh}\n")).unwrap();
            make_executable(&p);
            p
        }
    }

    fn helper(dir: &Path, name: &str, sh: &str, cmd: &str) -> HelperCounter {
        HelperCounter::new(script(dir, name, sh, cmd).to_str().unwrap()).unwrap()
    }

    /// A stand-in for a hardware key: a helper that holds `key` and prints
    /// the HMAC-SHA-384 of its stdin (OpenSSL on Unix, .NET's HMACSHA384
    /// through PowerShell on Windows). It refuses an unknown operation or
    /// purpose, as a real helper should.
    fn hw_helper(dir: &Path, name: &str, key: &[u8]) -> HardwareKey {
        let hex = slots::hex(key);
        let sh = format!(
            "[ \"$1\" = hmac-sha384 ] || exit 2\ncase \"$2\" in slots|state|counter) ;; *) exit 2;; esac\nopenssl dgst -sha384 -mac HMAC -macopt hexkey:{hex} -r | cut -d' ' -f1"
        );
        if cfg!(windows) {
            let bytes: Vec<String> = key.iter().map(|b| format!("0x{b:02x}")).collect();
            let ps1 = format!(
                "param([string]$op, [string]$purpose)\n\
                 if ($op -ne 'hmac-sha384') {{ exit 2 }}\n\
                 if (@('slots','state','counter') -notcontains $purpose) {{ exit 2 }}\n\
                 $ms = New-Object System.IO.MemoryStream\n\
                 [Console]::OpenStandardInput().CopyTo($ms)\n\
                 $key = [byte[]]({})\n\
                 $h = New-Object System.Security.Cryptography.HMACSHA384 -ArgumentList (,$key)\n\
                 $t = $h.ComputeHash($ms.ToArray())\n\
                 [Console]::Out.Write((($t | ForEach-Object {{ $_.ToString('x2') }}) -join '') + \"`n\")\n",
                bytes.join(",")
            );
            fs::write(dir.join(format!("{name}.ps1")), ps1).unwrap();
        }
        let cmd = format!(
            "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%~dp0{name}.ps1\" %*"
        );
        HardwareKey::new(script(dir, name, &sh, &cmd).to_str().unwrap()).unwrap()
    }

    /// HMAC-SHA-384, computed here, to check the helper protocol against.
    fn hmac384(key: &[u8], msg: &[u8]) -> [u8; HASH_BYTES] {
        use hmac::{Hmac, KeyInit, Mac};
        let mut m = <Hmac<sha2::Sha384> as KeyInit>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    const HW_A: [u8; 32] = [0xa5; 32];
    const HW_B: [u8; 32] = [0x5a; 32];

    #[test]
    fn tag_output_is_strict() {
        let good = "0123456789abcdef".repeat(6);
        for ok in [good.clone(), format!("{good}\n"), format!("{good}\r\n")] {
            let t = parse_tag(ok.as_bytes()).unwrap();
            assert_eq!(slots::hex(&t), good);
        }
        for bad in [
            String::new(),
            good[..95].to_string(),
            format!("{good}0"),
            good.to_uppercase(),
            format!(" {good}"),
            format!("{good} "),
            format!("{good}\n\n"),
            format!("{}g", &good[..95]),
            format!("0x{}", &good[..94]),
        ] {
            assert!(parse_tag(bad.as_bytes()).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn hardware_message_is_domain_separated() {
        let m = HardwareKey::message(Purpose::State, b"body");
        assert_eq!(m, b"strokepack/device-mac/v1\0state\0body");
        // No purpose's message is a prefix-shifted form of another's.
        for a in [Purpose::Slots, Purpose::State, Purpose::Counter] {
            for b in [Purpose::Slots, Purpose::State, Purpose::Counter] {
                if a != b {
                    assert_ne!(HardwareKey::message(a, b"x"), HardwareKey::message(b, b"x"));
                }
            }
        }
    }

    #[test]
    fn hardware_helper_speaks_the_protocol() {
        let dir = scratch("hw-protocol");
        let k = hw_helper(&dir, "hw", &HW_A);
        for p in [Purpose::Slots, Purpose::State, Purpose::Counter] {
            let tag = k.mac(p, b"payload").unwrap();
            assert_eq!(tag, hmac384(&HW_A, &HardwareKey::message(p, b"payload")));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardware_key_binds_record_state_and_counter() {
        let dir = scratch("hw-bind");
        let pack = key(9);
        let hw = DeviceSecret::Hardware(hw_helper(&dir, "a", &HW_A));
        let other_hw = DeviceSecret::Hardware(hw_helper(&dir, "b", &HW_B));
        // The record: verifies under this hardware key only.
        let r = Record::default().resealed();
        let bytes = r.encode(hw.record_auth(&pack).as_ref()).unwrap();
        assert_eq!(
            Record::from_bytes(&bytes, hw.record_auth(&pack).as_ref()).unwrap(),
            r
        );
        // The stored tag is the hardware's tag of the pack-key MAC.
        let inner = MacKey::derive_for(HW_RECORD_SALT, pack.as_bytes(), HW_RECORD_INFO);
        let body = &bytes[..bytes.len() - HASH_BYTES];
        assert_eq!(
            &bytes[bytes.len() - HASH_BYTES..],
            &hmac384(
                &HW_A,
                &HardwareKey::message(Purpose::Slots, &inner.tag(body))
            )
        );
        for wrong in [other_hw.record_auth(&pack), device(1).record_auth(&pack)] {
            let e = Record::from_bytes(&bytes, wrong.as_ref()).unwrap_err();
            assert_eq!(e.exit_code().1, "auth_failed");
        }
        assert!(Record::from_bytes(&bytes, hw.record_auth(&key(8)).as_ref()).is_err());
        // State and counter file, with the counter under the hardware key.
        let counter_path = dir.join("device.counter");
        let fc = FileCounter::new(&counter_path, &hw);
        assert!(fc.create_if_missing().unwrap());
        let bind = Binding::new(Some(hw), Some(Box::new(fc)), Some(&pack), Profile::Dev).unwrap();
        assert_eq!(bind.mode(), "hardware_key+file");
        let p = dir.join("device.state");
        bind.save_state(&p, state(1), 0).unwrap();
        let old = fs::read(&p).unwrap();
        bind.save_state(&p, state(2), 1).unwrap();
        assert_eq!(bind.load_state(&p).unwrap(), (state(2), 2));
        fs::write(&p, &old).unwrap();
        assert_eq!(
            bind.load_state(&p).unwrap_err().exit_code().1,
            "rollback_refused"
        );
        // A key-file device, or another hardware key, can't read them.
        let kf = Binding::new(Some(device(1)), None, None, Profile::Dev).unwrap();
        assert_eq!(kf.load_state(&p).unwrap_err().exit_code().1, "auth_failed");
        let other = Binding::new(Some(other_hw), None, None, Profile::Dev).unwrap();
        assert_eq!(
            other.load_state(&p).unwrap_err().exit_code().1,
            "auth_failed"
        );
        let wrong_counter = FileCounter::new(&counter_path, &device(1));
        assert_eq!(
            wrong_counter
                .read(CounterName::State)
                .unwrap_err()
                .exit_code()
                .1,
            "auth_failed"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn counter_file_moves_from_key_file_to_hardware() {
        let dir = scratch("hw-move");
        let p = dir.join("device.counter");
        let old = FileCounter::new(&p, &device(1));
        old.create_if_missing().unwrap();
        old.advance(CounterName::Slots, 7).unwrap();
        old.advance(CounterName::State, 4).unwrap();
        let hw = DeviceSecret::Hardware(hw_helper(&dir, "a", &HW_A));
        let new = FileCounter::new(&p, &hw);
        assert!(new.reseal_from(&old).unwrap());
        assert!(!new.reseal_from(&old).unwrap(), "once only");
        assert_eq!(new.read(CounterName::Slots).unwrap(), 7);
        assert_eq!(new.read(CounterName::State).unwrap(), 4);
        assert!(
            old.read(CounterName::Slots).is_err(),
            "the old key no longer reads it"
        );
        // A file neither key verifies is refused, not rewritten.
        let stranger = FileCounter::new(&p, &device(2));
        let third = FileCounter::new(&p, &device(3));
        assert!(third.reseal_from(&stranger).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardware_failures_fail_closed_as_key_missing() {
        let dir = scratch("hw-fail");
        let tag = "ab".repeat(48);
        let cases = [
            (
                "exits",
                "echo {tag}; exit 1".replace("{tag}", &tag),
                format!("echo {tag}\nexit /b 1"),
            ),
            (
                "upper",
                format!("echo {}", tag.to_uppercase()),
                format!("echo {}", tag.to_uppercase()),
            ),
            (
                "short",
                format!("echo {}", &tag[..94]),
                format!("echo {}", &tag[..94]),
            ),
            ("silent", "true".into(), "rem nothing".into()),
            (
                "twice",
                format!("echo {tag}; echo {tag}"),
                format!("echo {tag}\necho {tag}"),
            ),
        ];
        for (name, sh, cmd) in &cases {
            let k = HardwareKey::new(script(&dir, name, sh, cmd).to_str().unwrap()).unwrap();
            let e = k.mac(Purpose::State, b"x").unwrap_err();
            assert_eq!(e.exit_code().1, "key_missing", "{name}: {e}");
        }
        let slow = HardwareKey::new(
            script(&dir, "slow", "sleep 5", "ping -n 6 127.0.0.1 >nul")
                .to_str()
                .unwrap(),
        )
        .unwrap()
        .with_timeout(Duration::from_millis(300));
        let e = slow.mac(Purpose::State, b"x").unwrap_err();
        assert!(e.to_string().contains("did not finish"), "{e}");
        // A record or state file behind a broken helper: key_missing, not
        // "changed", so the device reports a hardware fault.
        let broken = DeviceSecret::Hardware(
            HardwareKey::new(
                script(&dir, "broken", "exit 1", "exit /b 1")
                    .to_str()
                    .unwrap(),
            )
            .unwrap(),
        );
        let bind = Binding::new(Some(broken), None, None, Profile::Dev).unwrap();
        let p = dir.join("device.state");
        assert_eq!(
            bind.save_state(&p, state(1), 0).unwrap_err().exit_code().1,
            "key_missing"
        );
        assert!(!p.exists(), "nothing written when the tag can't be made");
        let good = Binding::new(
            Some(DeviceSecret::Hardware(hw_helper(&dir, "a", &HW_A))),
            None,
            None,
            Profile::Dev,
        )
        .unwrap();
        good.save_state(&p, state(1), 0).unwrap();
        assert_eq!(
            bind.load_state(&p).unwrap_err().exit_code().1,
            "key_missing"
        );
        assert!(
            HardwareKey::new("relative.sh").is_err()
                && HardwareKey::new(dir.to_str().unwrap()).is_err(),
            "absolute regular files only"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_runs_and_fails_closed() {
        let dir = scratch("helper-run");
        let store = dir.join("v");
        let ok = helper(
            &dir,
            "ok",
            &format!(
                "f='{}'; [ -f \"$f\" ] || echo 0 > \"$f\"; if [ \"$1\" = advance ]; then v=$(cat \"$f\"); [ \"$3\" -gt \"$v\" ] && echo \"$3\" > \"$f\"; fi; cat \"$f\"",
                store.display()
            ),
            &format!(
                "set \"f={}\"\nif not exist \"%f%\" (>\"%f%\" echo 0)\nset /p v=<\"%f%\"\nif not \"%1\"==\"advance\" goto out\nif %3 LEQ %v% goto out\n>\"%f%\" echo %3\nset v=%3\n:out\necho %v%",
                store.display()
            ),
        );
        assert_eq!(ok.read(CounterName::Slots).unwrap(), 0);
        assert_eq!(ok.advance(CounterName::Slots, 4).unwrap(), 4);
        assert_eq!(
            ok.advance(CounterName::Slots, 2).unwrap(),
            4,
            "never lowered"
        );
        assert_eq!(ok.read(CounterName::Slots).unwrap(), 4);
        // A helper that reports a value below the one asked for.
        let lies = helper(&dir, "lies", "echo 1", "echo 1");
        assert_eq!(
            lies.advance(CounterName::Slots, 4)
                .unwrap_err()
                .exit_code()
                .1,
            "rollback_refused"
        );
        // A failing exit, even with a number printed.
        let fails = helper(&dir, "fails", "echo 9; exit 1", "echo 9\nexit /b 1");
        assert!(fails.read(CounterName::State).is_err());
        // Output that is not one decimal number.
        let junk = helper(&dir, "junk", "echo nine", "echo nine");
        assert!(junk.read(CounterName::State).is_err());
        let two = helper(&dir, "two", "echo 1; echo 2", "echo 1\necho 2");
        assert!(two.read(CounterName::State).is_err());
        let silent = helper(&dir, "silent", "true", "rem nothing");
        assert!(silent.read(CounterName::State).is_err());
        // A helper that hangs is stopped at the time limit.
        let slow = helper(
            &dir,
            "slow",
            "sleep 5; echo 1",
            "ping -n 6 127.0.0.1 >nul\necho 1",
        )
        .with_timeout(Duration::from_millis(300));
        let started = Instant::now();
        let e = slow.read(CounterName::State).unwrap_err();
        assert!(e.to_string().contains("did not finish"), "{e}");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the time limit held"
        );
        // The helper never sees strokepack's secrets.
        let secret = helper(
            &dir,
            "secret",
            "[ -z \"$STROKEPACK_KEY_FILE$STROKEPACK_DEVICE_KEY\" ] && echo 1",
            "if \"%STROKEPACK_KEY_FILE%%STROKEPACK_DEVICE_KEY%\"==\"\" echo 1",
        );
        // SAFETY: no other test in this binary reads these variables.
        unsafe {
            std::env::set_var("STROKEPACK_DEVICE_KEY", "device.key");
            std::env::set_var("STROKEPACK_KEY_FILE", "pack.key");
        }
        let r = secret.read(CounterName::State);
        unsafe {
            std::env::remove_var("STROKEPACK_DEVICE_KEY");
            std::env::remove_var("STROKEPACK_KEY_FILE");
        }
        assert_eq!(
            r.unwrap(),
            1,
            "the helper must not see strokepack's secrets"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A hardware key whose helper is never run (enough for `meets`).
    fn idle_hardware() -> DeviceSecret {
        let exe = std::env::current_exe().unwrap();
        DeviceSecret::Hardware(HardwareKey::new(exe.to_str().unwrap()).unwrap())
    }

    #[test]
    fn profiles_need_what_they_say() {
        type Make = fn() -> Binding;
        let cases: [(&str, Make, [bool; 3]); 7] = [
            ("none", Binding::default, [true, false, false]),
            (
                "key file",
                || Binding::new(Some(device(1)), None, None, Profile::Dev).unwrap(),
                [true, false, false],
            ),
            (
                "key file + counter file",
                || {
                    Binding::new(
                        Some(device(1)),
                        Some(Box::new(MemCounter::default())),
                        None,
                        Profile::Dev,
                    )
                    .unwrap()
                },
                [true, false, false],
            ),
            (
                "key file + hardware counter",
                || Binding::new(Some(device(1)), Some(hw_counter()), None, Profile::Dev).unwrap(),
                [true, true, false],
            ),
            (
                "hardware key",
                || Binding::new(Some(idle_hardware()), None, None, Profile::Dev).unwrap(),
                [true, false, false],
            ),
            (
                "hardware key + counter file",
                || {
                    Binding::new(
                        Some(idle_hardware()),
                        Some(Box::new(MemCounter::default())),
                        None,
                        Profile::Dev,
                    )
                    .unwrap()
                },
                [true, false, false],
            ),
            (
                "hardware key + hardware counter",
                || {
                    Binding::new(
                        Some(idle_hardware()),
                        Some(hw_counter()),
                        None,
                        Profile::Dev,
                    )
                    .unwrap()
                },
                [true, true, true],
            ),
        ];
        for (what, make, want) in cases {
            let b = make();
            for (p, ok) in Profile::ALL.into_iter().zip(want) {
                assert_eq!(b.meets(p), ok, "{what} meets {p}");
                // Declared up front: accepted exactly when met.
                assert_eq!(make().raise(p, "test").is_ok(), ok, "{what} raise {p}");
            }
        }
        // A declared profile the options don't meet: refused when built.
        let e = Binding::new(
            Some(device(1)),
            Some(Box::new(MemCounter::default())),
            None,
            Profile::KeyFile,
        )
        .err()
        .unwrap();
        assert_eq!(e.exit_code().1, "key_missing");
        assert!(e.to_string().contains("profile keyfile"), "{e}");
        let e = Binding::new(Some(device(1)), Some(hw_counter()), None, Profile::Hardware)
            .err()
            .unwrap();
        assert!(
            e.to_string()
                .contains("--device-key-helper and --counter-helper"),
            "{e}"
        );
        assert!(Binding::new(None, None, None, Profile::KeyFile).is_err());
        assert_eq!(
            Binding::new(Some(device(1)), Some(hw_counter()), None, Profile::KeyFile)
                .unwrap()
                .profile(),
            Profile::KeyFile
        );
    }

    #[test]
    fn profile_only_goes_up() {
        let b = Binding::new(
            Some(idle_hardware()),
            Some(hw_counter()),
            None,
            Profile::KeyFile,
        )
        .unwrap();
        b.raise(Profile::Dev, "test").unwrap();
        assert_eq!(
            b.profile(),
            Profile::KeyFile,
            "a weaker file never lowers it"
        );
        b.raise(Profile::Hardware, "test").unwrap();
        assert_eq!(b.profile(), Profile::Hardware);
        b.raise(Profile::KeyFile, "test").unwrap();
        assert_eq!(b.profile(), Profile::Hardware);
        // A refused raise leaves the profile as it was.
        let k = Binding::new(Some(device(1)), Some(hw_counter()), None, Profile::Dev).unwrap();
        assert!(k.raise(Profile::Hardware, "test").is_err());
        assert_eq!(k.profile(), Profile::Dev);
    }

    #[test]
    fn sealed_state_carries_its_profile() {
        let dir = scratch("profile-state");
        let path = dir.join("device.state");
        // Sealed at keyfile by a run that meets it.
        let strict =
            Binding::new(Some(device(3)), Some(hw_counter()), None, Profile::KeyFile).unwrap();
        let (st, g) = strict.load_state(&path).unwrap();
        strict
            .save_state(&path, st.after_accepting(1, 1_800_000_000), g)
            .unwrap();
        // The same key with a counter file, declaring nothing: refused.
        let weak = Binding::new(
            Some(device(3)),
            Some(Box::new(MemCounter::default())),
            None,
            Profile::Dev,
        )
        .unwrap();
        let e = weak.load_state(&path).unwrap_err();
        assert_eq!(e.exit_code().1, "key_missing");
        assert!(e.to_string().contains("sealed at profile keyfile"), "{e}");
        // The key alone, no counter: refused too.
        let bare = Binding::new(Some(device(3)), None, None, Profile::Dev).unwrap();
        assert!(bare.load_state(&path).is_err());
        // A run that meets it, declaring only dev: accepted, and it keeps
        // the profile when it saves.
        let ok = Binding::new(Some(device(3)), Some(hw_counter()), None, Profile::Dev).unwrap();
        let (st, g) = ok.load_state(&path).unwrap();
        assert_eq!(ok.profile(), Profile::KeyFile);
        ok.save_state(&path, st, g).unwrap();
        let (_, _, p) = DeviceState::from_sealed_bytes(
            &fs::read(&path).unwrap(),
            device(3).state_auth().as_ref(),
        )
        .unwrap();
        assert_eq!(p, Profile::KeyFile);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_profile_bytes_are_refused_even_with_a_good_mac() {
        let k = DeviceState::seal_key(&[7; 32]);
        let mut b = state(1).to_sealed_bytes(4, Profile::Hardware, &k).unwrap();
        assert_eq!(b[28], Profile::Hardware.byte());
        for bad in [3u8, 0xff] {
            b[28] = bad;
            let body = b[..crate::device::SEALED_BYTES - HASH_BYTES].to_vec();
            let tag = k.tag(&body);
            b[crate::device::SEALED_BYTES - HASH_BYTES..].copy_from_slice(&tag);
            let e = DeviceState::from_sealed_bytes(&b, &k).unwrap_err();
            assert!(e.to_string().contains("unknown profile"), "{e}");
        }
        let pk = key(9);
        let mac = MacKey::derive(pk.as_bytes());
        let mut r = Record::default().resealed().encode(&mac).unwrap();
        let at = slots::RECORD_BYTES - HASH_BYTES - 1;
        assert_eq!(r[at], 0, "a default record is dev");
        r[at] = 3;
        let tag = mac.tag(&r[..at + 1]);
        r[at + 1..].copy_from_slice(&tag);
        let e = Record::from_bytes(&r, &mac).unwrap_err();
        assert!(e.to_string().contains("unknown profile"), "{e}");
    }

    #[test]
    fn slot_records_carry_the_profile() {
        let dir = scratch("profile-slots");
        let pk = key(9);
        let strict = Binding::new(
            Some(device(4)),
            Some(hw_counter()),
            Some(&pk),
            Profile::KeyFile,
        )
        .unwrap();
        let store = Records::new(SlotDir::lock(&dir).unwrap(), &pk, &strict);
        let r = store.load(&pk).unwrap().resealed();
        assert_eq!(r.profile, Profile::Dev, "a fresh record is dev until saved");
        store.save(&r).unwrap();
        assert_eq!(
            store.load(&pk).unwrap().profile,
            Profile::KeyFile,
            "saved at the run's profile"
        );
        drop(store);
        let weak = Binding::new(
            Some(device(4)),
            Some(Box::new(MemCounter::default())),
            Some(&pk),
            Profile::Dev,
        )
        .unwrap();
        let e = Records::new(SlotDir::lock_after_release(&dir).unwrap(), &pk, &weak)
            .load(&pk)
            .unwrap_err();
        assert_eq!(e.exit_code().1, "key_missing");
        assert!(
            e.to_string()
                .contains("slot record is sealed at profile keyfile"),
            "{e}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
