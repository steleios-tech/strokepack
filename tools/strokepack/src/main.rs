//! strokepack: compress, optionally encrypt, and write any file as strokes;
//! and the reverse, to read or run it.
//!
//!   strokepack pack   <in> <out.spk> [--encrypt] [--no-compress] [--force] [--base <full.spk>]
//!                     [--hash sha256|sha384|sha512]
//!   strokepack unpack <in.spk> <out|-> [--force] [--base <full.spk>]   (- = stdout)
//!                     [--min-hash sha256|sha384|sha512]
//!   strokepack bench  <file> [--encrypt] [--packed]
//!   strokepack convert <in.spk> <out.spk> [--packed] [--force]
//!                                       (text <-> packed strokes; no key needed)
//!   strokepack keygen <key-file>        (new random key; never overwrites)
//!   strokepack sign-keygen <private> <public>
//!                     [--classic | --ml-dsa-87 | --pure-ml-dsa-87]
//!                                       (signing keys: hybrid Ed25519 +
//!                                       ML-DSA-65; --ml-dsa-87 = hybrid with
//!                                       ML-DSA-87; --pure-ml-dsa-87 =
//!                                       ML-DSA-87 alone (CNSA 2.0);
//!                                       --classic = Ed25519 only)
//!   strokepack manifest <out.spm> <name>=<pack.spk>... --manifest-version <n>
//!                       --expires-in <seconds> [--packed] [--force]
//!                                       (one signature for a batch of packs)
//!   strokepack unpack <in.spk> <out|-> --manifest <m.spm> --name <name>
//!                     --state <device.state> [--start-time <unix|YYYY-MM-DD>]
//!                     [--min-manifest-version <n>] [--min-release <n>]
//!   strokepack slot-install <in.spk> --slots <dir> --manifest <m.spm> --name <name>
//!                     --state <device.state> (--trust <root> | --verify-key <k>)
//!                     --key-file <k> [--attempts 1-10]
//!   strokepack slot-start <out|-> --slots <dir> --key-file <k> [--force]
//!   strokepack slot-commit | slot-abort | slot-status | slot-verify --slots <dir> --key-file <k>
//!                                       (A/B install: see `slots`)
//!   strokepack seal (--device-key <k> | --device-key-helper <h> [--device-key <old k>])
//!                   [--state <device.state>] [--slots <dir> --key-file <k>]
//!                   [--counter <file> | --counter-helper <program>] [--profile <p>]
//!                                       (binds a device's state to it once: see `binding`)
//!
//! Device binding (unpack --manifest, slot-*, seal; see `binding`):
//! --device-key <file> or STROKEPACK_DEVICE_KEY seals the state file and the
//! slot record to this one device (--device-key-helper <absolute path>: with
//! a key kept in hardware, which strokepack never holds); --counter <file> or --counter-helper
//! <absolute path> (TPM, RPMB, secure element) refuses older copies of them.
//! --profile hardware|keyfile|dev (or STROKEPACK_PROFILE; the stricter wins)
//! refuses weaker combinations; seal records it in the device's files, so a
//! later run must meet it too (see `profile`).
//!
//! The device state file (see `device`) holds the last manifest version the
//! device accepted and a time floor; it is required, so a device can't
//! forget a version and be rolled back. --start-time is for devices without a
//! reliable clock: the device's time is the latest of its clock, the start
//! time and the stored floor.
//!
//! --hash picks the pack's hash suite (see `hash`): SHA-384 (the default),
//! SHA-512, or SHA-256 for old devices, used for its passphrase key
//! (PBKDF2-HMAC) and delta checks, and by any manifest that lists it.
//! --min-hash sets the weakest suite unpack accepts (default SHA-384; give
//! sha256 to read old files); a trust root's own suite (`hash` line in its
//! spec) is a minimum too.
//!
//! A manifest (see `manifest`) lists the hash and release of each pack in
//! a batch and is signed once; packs it covers need no signature of their
//! own. unpack --manifest needs a verify key, checks the manifest (signature,
//! expiry, version) and then accepts the pack only if it is listed, byte for
//! byte, under --name.
//!
//! --packed writes packed strokes: the same strokes, five per byte instead
//! of one character each (about 5.8x smaller; see `packed`). unpack, --base
//! and convert read either form.
//!
//! --base makes (or reads) a delta pack: only the difference from the version
//! stored in <full.spk>, which must itself be a full pack (never a delta, so
//! no fragile chains).
//!
//! Secrets, never on the command line (other users and shell history see it):
//! --key-file <path> or STROKEPACK_KEY_FILE: a random 256-bit key. Nothing to
//!   guess, so no slow derivation: the fast choice for servers.
//! otherwise STROKEPACK_PASSPHRASE or a hidden prompt: slowed on purpose
//!   (PBKDF2, 600k rounds) so guessing it is expensive.
//! Each pack records which kind it needs, so both kinds can be mixed (e.g. a
//! passphrase-made base with a key-file delta).

mod binding;
mod cipher;
mod compress;
mod delta;
mod device;
mod error;
mod hash;
mod log;
mod manifest;
mod merkle;
#[cfg(test)]
mod nist_kat;
#[cfg(test)]
mod null_inputs;
mod pack;
mod packed;
mod profile;
mod signing;
mod slots;
mod strokes;
mod trust;

use cipher::{AesGcm, Key, MAX_KEY_FILE_BYTES, Pbkdf2, Secret};
use compress::Gzip;
use error::PackError;
use hash::HashSuite;
use manifest::Clock;
use pack::{
    MAX_FILE_BYTES, MAX_PACK_BYTES, MAX_STROKE_FILE_BYTES, Needs, Options, Packer, Timings,
};
use packed::{PackedStrokes, is_packed, packed_len};
use signing::{MAX_SIGN_KEY_FILE_BYTES, Scheme, SignKey, VerifyKey};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use strokes::{ByteStrokes, StrokeCodec, StrokeDecoder};

const PASSPHRASE_ENV: &str = "STROKEPACK_PASSPHRASE";
const KEY_FILE_ENV: &str = "STROKEPACK_KEY_FILE";
/// Private signing key file (build server, for pack).
const SIGN_KEY_ENV: &str = "STROKEPACK_SIGN_KEY";
/// Public verify key file (devices, for unpack): only signed packs accepted.
const VERIFY_KEY_ENV: &str = "STROKEPACK_VERIFY_KEY";

struct Args {
    command: String,
    paths: Vec<String>,
    encrypt: bool,
    compress: bool,
    force: bool,
    base: Option<String>,
    key_file: Option<String>,
    sign_key: Option<String>,
    verify_key: Option<String>,
    release: u64,
    min_release: u64,
    /// sign-keygen only: Ed25519 keys instead of hybrid ones.
    classic: bool,
    /// sign-keygen only: hybrid keys with ML-DSA-87 instead of ML-DSA-65.
    ml_dsa_87: bool,
    /// sign-keygen only: ML-DSA-87 keys with no Ed25519 part (CNSA 2.0).
    pure_ml_dsa_87: bool,
    /// pack, bench, convert, manifest: write packed strokes (5 per byte).
    packed: bool,
    /// unpack: the manifest that covers the pack, and the pack's name in it.
    manifest: Option<String>,
    name: Option<String>,
    /// manifest: the new manifest's version; unpack: the lowest accepted.
    manifest_version: u64,
    min_manifest_version: u64,
    /// manifest: lifetime in seconds from now.
    expires_in: u64,
    /// unpack --manifest: the device state file (last manifest version, time floor).
    state: Option<String>,
    /// unpack --manifest: a trusted start time for devices without a reliable clock.
    start_time: Option<u64>,
    /// manifest: write a Merkle manifest (one proof file per pack) into a folder.
    merkle: bool,
    /// unpack --manifest: the device's trusted root (keys and roles) instead
    /// of a single verify key.
    trust: Option<String>,
    /// pack: the hash suite of the new pack (and of manifests listing it).
    hash: Option<HashSuite>,
    /// unpack: refuse packs, manifests and proofs of a weaker suite.
    min_hash: Option<HashSuite>,
    /// slot-*: the A/B slots directory (see `slots`).
    slots: Option<String>,
    /// slot-install: how many starts the trial gets (0 = the default).
    attempts: u8,
    /// unpack --manifest, slot-*, seal: this device's own key (see `binding`).
    device_key: Option<String>,
    /// A device key kept in hardware: the helper program that uses it.
    device_key_helper: Option<String>,
    /// A monotonic counter file, or a helper program for a hardware one.
    counter: Option<String>,
    counter_helper: Option<String>,
    /// The binding profile this run declares (see `profile`).
    profile: Option<profile::Profile>,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from(argv: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut args = Args {
        command: String::new(),
        paths: vec![],
        encrypt: false,
        compress: true,
        force: false,
        base: None,
        key_file: None,
        sign_key: None,
        verify_key: None,
        release: 0,
        min_release: 0,
        classic: false,
        ml_dsa_87: false,
        pure_ml_dsa_87: false,
        packed: false,
        manifest: None,
        name: None,
        manifest_version: 0,
        min_manifest_version: 0,
        expires_in: 0,
        state: None,
        start_time: None,
        merkle: false,
        trust: None,
        hash: None,
        min_hash: None,
        slots: None,
        attempts: 0,
        device_key: None,
        device_key_helper: None,
        counter: None,
        counter_helper: None,
        profile: None,
    };
    // No empty argument: an empty path or value is a mistake (an unset
    // variable in a script), never a request for the current directory.
    let argv: Vec<String> = argv.collect();
    if argv.iter().any(|a| a.is_empty()) {
        return Err("empty argument: paths and option values can't be empty".into());
    }
    let mut argv = argv.into_iter();
    while let Some(a) = argv.next() {
        match a.as_str() {
            "--encrypt" => args.encrypt = true,
            "--no-compress" => args.compress = false,
            "--force" => args.force = true,
            "--classic" => args.classic = true,
            "--ml-dsa-87" => args.ml_dsa_87 = true,
            "--pure-ml-dsa-87" => args.pure_ml_dsa_87 = true,
            "--packed" => args.packed = true,
            "--merkle" => args.merkle = true,
            "--base" => match argv.next() {
                Some(p) if !p.starts_with('-') && args.base.is_none() => args.base = Some(p),
                _ => return Err("--base needs one path to a full pack".into()),
            },
            "--release"
            | "--min-release"
            | "--manifest-version"
            | "--min-manifest-version"
            | "--expires-in" => {
                let n = argv
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("{a} needs a whole number from 1"))?;
                let slot = match a.as_str() {
                    "--release" => &mut args.release,
                    "--min-release" => &mut args.min_release,
                    "--manifest-version" => &mut args.manifest_version,
                    "--min-manifest-version" => &mut args.min_manifest_version,
                    _ => &mut args.expires_in,
                };
                if *slot != 0 {
                    return Err(format!("{a} given twice"));
                }
                *slot = n;
            }
            "--start-time" => match argv.next() {
                Some(v) if args.start_time.is_none() => {
                    args.start_time = Some(device::parse_start_time(&v)?);
                }
                _ => return Err("--start-time needs one value, given once".into()),
            },
            "--hash" | "--min-hash" => {
                let slot = if a == "--hash" {
                    &mut args.hash
                } else {
                    &mut args.min_hash
                };
                let suite = match argv.next() {
                    Some(v) => HashSuite::parse(&v).map_err(|e| format!("{a}: {e}"))?,
                    None => return Err(format!("{a} needs sha256, sha384 or sha512")),
                };
                if slot.replace(suite).is_some() {
                    return Err(format!("{a} given twice"));
                }
            }
            "--slots" => match argv.next() {
                Some(p) if !p.starts_with('-') && args.slots.is_none() => args.slots = Some(p),
                _ => return Err("--slots needs one path to the slots directory".into()),
            },
            "--attempts" => {
                let n = argv
                    .next()
                    .and_then(|v| v.parse::<u8>().ok())
                    .filter(|n| (1..=slots::MAX_ATTEMPTS).contains(n))
                    .ok_or_else(|| {
                        format!(
                            "--attempts needs a whole number from 1 to {}",
                            slots::MAX_ATTEMPTS
                        )
                    })?;
                if args.attempts != 0 {
                    return Err("--attempts given twice".into());
                }
                args.attempts = n;
            }
            "--device-key" | "--device-key-helper" | "--counter" | "--counter-helper" => {
                let slot = match a.as_str() {
                    "--device-key" => &mut args.device_key,
                    "--device-key-helper" => &mut args.device_key_helper,
                    "--counter" => &mut args.counter,
                    _ => &mut args.counter_helper,
                };
                match argv.next() {
                    Some(p) if !p.starts_with('-') && slot.is_none() => *slot = Some(p),
                    _ => return Err(format!("{a} needs one path, given once")),
                }
            }
            "--profile" => match argv.next().as_deref().map(profile::Profile::parse) {
                Some(Some(p)) if args.profile.is_none() => args.profile = Some(p),
                _ => return Err("--profile needs hardware, keyfile or dev, given once".into()),
            },
            "--state" => match argv.next() {
                Some(p) if !p.starts_with('-') && args.state.is_none() => args.state = Some(p),
                _ => return Err("--state needs one path to the device state file".into()),
            },
            "--sign-key" | "--verify-key" | "--manifest" | "--name" | "--trust" => {
                let slot = match a.as_str() {
                    "--sign-key" => &mut args.sign_key,
                    "--verify-key" => &mut args.verify_key,
                    "--manifest" => &mut args.manifest,
                    "--trust" => &mut args.trust,
                    _ => &mut args.name,
                };
                match argv.next() {
                    Some(p) if !p.starts_with('-') && slot.is_none() => *slot = Some(p),
                    _ => return Err(format!("{a} needs one value")),
                }
            }
            "--key-file" => match argv.next() {
                Some(p) if !p.starts_with('-') && args.key_file.is_none() => {
                    args.key_file = Some(p)
                }
                _ => return Err("--key-file needs one path".into()),
            },
            "-" => args.paths.push(a),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            _ if args.command.is_empty() => args.command = a,
            _ => args.paths.push(a),
        }
    }
    let need = match args.command.as_str() {
        "pack" | "unpack" | "sign-keygen" | "convert" | "root" | "root-sign" => 2,
        "trust" => 0, // checked below
        "bench" | "keygen" | "slot-install" | "slot-start" => 1,
        "slot-commit" | "slot-abort" | "slot-status" | "slot-verify" | "seal" => 0,
        "manifest" => 0, // checked below
        "" => return Err("missing command".into()),
        c => return Err(format!("unknown command {c}")),
    };
    if args.command == "manifest" {
        check_manifest_args(&args)?;
    } else if args.command == "trust" {
        if args.paths.len() < 2 || args.paths.len() > 1 + MAX_TRUST_CHAIN {
            return Err(format!(
                "trust needs the trusted root and 1 to {MAX_TRUST_CHAIN} newer roots, oldest first"
            ));
        }
    } else if args.paths.len() != need {
        return Err(format!("{} needs {need} path(s)", args.command));
    }
    if (args.manifest_version > 0 || args.expires_in > 0) && args.command != "manifest" {
        return Err("--manifest-version and --expires-in work with manifest only".into());
    }
    let installs = args.command == "slot-install";
    let verifies = args.command == "unpack" || installs;
    if (args.manifest.is_some() || args.name.is_some() || args.min_manifest_version > 0)
        && !verifies
    {
        return Err(
            "--manifest, --name and --min-manifest-version work with unpack and slot-install only"
                .into(),
        );
    }
    if installs && args.manifest.is_none() {
        return Err(
            "slot-install needs --manifest and --name: only a signed, listed pack is installed"
                .into(),
        );
    }
    if verifies && args.manifest.is_some() != args.name.is_some() {
        return Err("--manifest and --name go together".into());
    }
    if verifies && args.manifest.is_some() && args.state.is_none() {
        return Err(
            "--manifest needs --state <file>: the device must remember the last manifest version"
                .into(),
        );
    }
    if args.start_time.is_some() && !(verifies && args.manifest.is_some()) {
        return Err("--start-time works with unpack --manifest and slot-install only".into());
    }
    if args.state.is_some() && !(verifies && args.manifest.is_some()) && args.command != "seal" {
        return Err("--state works with unpack --manifest, slot-install and seal only".into());
    }
    if matches!(args.command.as_str(), "root" | "root-sign" | "trust")
        && (args.encrypt
            || !args.compress
            || args.key_file.is_some()
            || args.base.is_some()
            || args.release > 0
            || args.classic
            || args.ml_dsa_87
            || args.pure_ml_dsa_87
            || args.merkle)
    {
        return Err(format!(
            "{} takes no encryption, compression, release or manifest options",
            args.command
        ));
    }
    if args.command == "trust" && (args.packed || args.force) {
        return Err("trust takes only root files (it always updates the trusted root)".into());
    }
    if args.trust.is_some() && !(verifies && args.manifest.is_some()) {
        return Err("--trust works with unpack --manifest and slot-install only".into());
    }
    if args.trust.is_some() && args.verify_key.is_some() {
        return Err("give --trust or --verify-key, not both".into());
    }
    if args.merkle && args.command != "manifest" {
        return Err("--merkle works with manifest only".into());
    }
    if args.min_manifest_version > 0 && args.manifest.is_none() {
        return Err("--min-manifest-version needs --manifest".into());
    }
    if args.manifest.is_some() && args.base.is_some() {
        return Err("--manifest does not work with --base (delta packs)".into());
    }
    if args.base.is_some() && !matches!(args.command.as_str(), "pack" | "unpack") {
        return Err("--base works with pack and unpack only".into());
    }
    if args.release > 0 && !(args.command == "pack" && args.encrypt) {
        return Err(
            "--release needs pack --encrypt (only encrypted headers are tamper-proof)".into(),
        );
    }
    if args.min_release > 0 && !verifies {
        return Err("--min-release works with unpack and slot-install only".into());
    }
    if args.sign_key.is_some()
        && !matches!(args.command.as_str(), "pack" | "manifest" | "root-sign")
    {
        return Err("--sign-key works with pack, manifest and root-sign only".into());
    }
    if args.verify_key.is_some() && !verifies {
        return Err("--verify-key works with unpack and slot-install only".into());
    }
    if args.command == "sign-keygen"
        && (args.force || args.key_file.is_some() || args.encrypt || args.base.is_some())
    {
        return Err(
            "sign-keygen takes only the new private and public key paths (it never overwrites)"
                .into(),
        );
    }
    if args.packed
        && !matches!(
            args.command.as_str(),
            "pack" | "bench" | "convert" | "manifest" | "root" | "root-sign"
        )
    {
        return Err(
            "--packed works with pack, bench, convert, manifest, root and root-sign only".into(),
        );
    }
    if args.command == "convert" && (args.encrypt || args.key_file.is_some() || !args.compress) {
        return Err(
            "convert only re-encodes strokes: it takes no key, --encrypt or --no-compress".into(),
        );
    }
    if args.classic && args.command != "sign-keygen" {
        return Err("--classic works with sign-keygen only".into());
    }
    if args.ml_dsa_87 && args.command != "sign-keygen" {
        return Err("--ml-dsa-87 works with sign-keygen only".into());
    }
    if args.pure_ml_dsa_87 && args.command != "sign-keygen" {
        return Err("--pure-ml-dsa-87 works with sign-keygen only".into());
    }
    if [args.classic, args.ml_dsa_87, args.pure_ml_dsa_87]
        .iter()
        .filter(|&&f| f)
        .count()
        > 1
    {
        return Err("choose one of --classic, --ml-dsa-87 and --pure-ml-dsa-87".into());
    }
    if args.hash.is_some() && args.command != "pack" {
        return Err(
            "--hash works with pack only (a manifest uses its packs' hash; a trust root \
             takes a `hash` line in its spec)"
                .into(),
        );
    }
    if args.min_hash.is_some() && !verifies {
        return Err("--min-hash works with unpack and slot-install only".into());
    }
    check_slot_args(&args)?;
    check_binding_args(&args)?;
    if args.command == "keygen" && (args.force || args.key_file.is_some() || args.encrypt) {
        return Err("keygen takes only the new key file's path (it never overwrites)".into());
    }
    Ok(args)
}

/// slot-*: every slot command needs --slots, and takes nothing that would
/// make or change a pack. Only slot-install takes --attempts; only
/// slot-start writes an output (so only it takes --force).
fn check_slot_args(args: &Args) -> Result<(), String> {
    let slot_command = args.command.starts_with("slot-");
    if !slot_command {
        if args.attempts != 0 {
            return Err("--attempts works with slot-install only".into());
        }
        if args.slots.is_some() && args.command != "seal" {
            return Err("--slots works with the slot-* commands and seal only".into());
        }
        return Ok(());
    }
    if args.slots.is_none() {
        return Err(format!("{} needs --slots <dir>", args.command));
    }
    if args.attempts != 0 && args.command != "slot-install" {
        return Err("--attempts works with slot-install only".into());
    }
    if args.force && args.command != "slot-start" {
        return Err("--force works with slot-start only (for its output)".into());
    }
    if args.encrypt
        || !args.compress
        || args.base.is_some()
        || args.release > 0
        || args.packed
        || args.classic
        || args.ml_dsa_87
        || args.pure_ml_dsa_87
        || args.merkle
        || args.sign_key.is_some()
        || args.hash.is_some()
    {
        return Err(format!(
            "{} takes no pack-making, delta or signing-key options",
            args.command
        ));
    }
    Ok(())
}

/// Device binding (see `binding`): the options work where the device state
/// or slot record is read; a counter goes with a device key (checked at run
/// time, since the key may come from STROKEPACK_DEVICE_KEY); seal takes only
/// the binding options and the files it converts.
fn check_binding_args(args: &Args) -> Result<(), String> {
    let binds = (args.command == "unpack" && args.manifest.is_some())
        || args.command.starts_with("slot-")
        || args.command == "seal";
    if (args.device_key.is_some()
        || args.device_key_helper.is_some()
        || args.counter.is_some()
        || args.counter_helper.is_some()
        || args.profile.is_some())
        && !binds
    {
        return Err(
            "--device-key, --device-key-helper, --counter, --counter-helper and --profile work with unpack --manifest, the slot-* commands and seal only"
                .into(),
        );
    }
    // What a declared profile needs is checked at run time too (the key may
    // come from STROKEPACK_DEVICE_KEY, the profile from STROKEPACK_PROFILE);
    // here, the combinations no environment can fix.
    if let Some(p) = args.profile
        && p > profile::Profile::Dev
    {
        if args.counter.is_some() {
            return Err(format!(
                "--profile {p} refuses --counter (a counter file is for development): use --counter-helper"
            ));
        }
        if args.counter_helper.is_none() {
            return Err(format!("--profile {p} needs {}", p.needs()));
        }
        if p == profile::Profile::Hardware && args.device_key_helper.is_none() {
            return Err(format!("--profile {p} needs {}", p.needs()));
        }
    }
    if args.counter.is_some() && args.counter_helper.is_some() {
        return Err("give --counter or --counter-helper, not both".into());
    }
    for (opt, path) in [
        ("--counter-helper", &args.counter_helper),
        ("--device-key-helper", &args.device_key_helper),
    ] {
        if let Some(h) = path
            && !Path::new(h).is_absolute()
        {
            return Err(format!("{opt} needs an absolute path (no PATH search)"));
        }
    }
    // Both kinds of device key: only seal, moving a device from its key
    // file (the old secret) to the hardware key.
    if args.device_key.is_some() && args.device_key_helper.is_some() && args.command != "seal" {
        return Err(
            "give --device-key or --device-key-helper, not both (seal takes both to move a device to hardware)"
                .into(),
        );
    }
    if args.command == "seal" {
        if args.state.is_none() && args.slots.is_none() {
            return Err("seal needs --state <file>, --slots <dir>, or both".into());
        }
        if args.force
            || args.encrypt
            || !args.compress
            || args.base.is_some()
            || args.release > 0
            || args.min_release > 0
            || args.packed
            || args.classic
            || args.ml_dsa_87
            || args.pure_ml_dsa_87
            || args.merkle
            || args.sign_key.is_some()
            || args.verify_key.is_some()
            || args.trust.is_some()
            || args.hash.is_some()
            || args.min_hash.is_some()
        {
            return Err(
                "seal takes only --device-key, --state, --slots, --key-file, a counter and --profile"
                    .into(),
            );
        }
    }
    Ok(())
}

/// manifest <out> <name>=<pack>...: one to MAX_ENTRIES packs, a version, a
/// bounded lifetime, and no encryption options (a manifest is public).
fn check_manifest_args(args: &Args) -> Result<(), String> {
    let packs = args.paths.len().saturating_sub(1);
    if packs == 0 || packs > manifest::MAX_ENTRIES {
        return Err(format!(
            "manifest needs an output path and 1 to {} <name>=<pack> pairs",
            manifest::MAX_ENTRIES
        ));
    }
    for spec in &args.paths[1..] {
        match spec.split_once('=') {
            Some((name, path)) if !path.is_empty() => {
                manifest::validate_name(name.as_bytes()).map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("expected <name>=<pack>, got {spec}")),
        }
    }
    if args.manifest_version == 0 {
        return Err("manifest needs --manifest-version <n> (higher than the last one)".into());
    }
    if args.expires_in == 0 || args.expires_in > manifest::MAX_LIFETIME_SECS {
        return Err(format!(
            "manifest needs --expires-in <seconds>, at most {}",
            manifest::MAX_LIFETIME_SECS
        ));
    }
    if args.encrypt
        || args.key_file.is_some()
        || args.base.is_some()
        || !args.compress
        || args.release > 0
        || args.classic
        || args.ml_dsa_87
        || args.pure_ml_dsa_87
    {
        return Err(
            "manifest takes only pack names, versions, expiry, --packed and --force".into(),
        );
    }
    Ok(())
}

fn passphrase(confirm: bool) -> Result<String, PackError> {
    if let Ok(p) = std::env::var(PASSPHRASE_ENV) {
        cipher::validate_passphrase(&p)?;
        return Ok(p);
    }
    let p = rpassword::prompt_password("Passphrase: ")?;
    cipher::validate_passphrase(&p)?;
    if confirm && rpassword::prompt_password("Repeat passphrase: ")? != p {
        return Err(PackError::Passphrase("the two entries differ".into()));
    }
    Ok(p)
}

fn read_limited(path: &str, limit: usize) -> Result<Vec<u8>, PackError> {
    let file = fs::File::open(path)?;
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(PackError::TooLarge(limit));
    }
    Ok(data)
}

/// Reads a stroke file in either form. Packed files are read whole (they
/// are at most 1.2x the pack size); text files stream in 64 KiB chunks
/// through `StrokeDecoder`, so memory stays at the decoded size.
fn decode_stroke_file(path: &str) -> Result<Vec<u8>, PackError> {
    decode_stroke_file_max(path, MAX_PACK_BYTES)
}

/// `decode_stroke_file` with a smaller cap on the decoded size.
fn decode_stroke_file_max(path: &str, max_bytes: usize) -> Result<Vec<u8>, PackError> {
    let mut file = fs::File::open(path)?;
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < head.len() {
        let n = file.read(&mut head[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if is_packed(&head[..got]) {
        let limit = packed_len(max_bytes);
        let mut data = head[..got].to_vec();
        file.take((limit - got) as u64 + 1).read_to_end(&mut data)?;
        if data.len() > limit {
            return Err(PackError::TooLarge(limit));
        }
        return PackedStrokes.decode(&data, max_bytes);
    }
    let max_stroke_bytes = if max_bytes == MAX_PACK_BYTES {
        MAX_STROKE_FILE_BYTES
    } else {
        max_bytes * (strokes::STROKES_PER_BYTE + 2)
    };
    let mut decoder = StrokeDecoder::new(max_bytes);
    decoder.push(&head[..got])?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = got;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n;
        if total > max_stroke_bytes {
            return Err(PackError::TooLarge(max_stroke_bytes));
        }
        decoder.push(&buf[..n])?;
    }
    decoder.finish()
}

/// Writes via a temp file, flushed, then renamed, so a crash never leaves half
/// a file, and
/// refuses to replace an existing file unless --force.
fn write_atomic(path: &str, data: &[u8], force: bool) -> Result<(), PackError> {
    if path == "-" {
        io::stdout().write_all(data)?;
        return Ok(io::stdout().flush()?);
    }
    let target = Path::new(path);
    if target.exists() && !force {
        return Err(PackError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{path} exists (use --force to replace it)"),
        )));
    }
    slots::write_durable(target, data)
}

fn ms(d: std::time::Duration) -> f64 {
    (d.as_secs_f64() * 1e6).round() / 1e3
}

fn timing_fields(t: &Timings) -> String {
    format!(
        "\"delta_ms\":{},\"compress_ms\":{},\"key_ms\":{},\"cipher_ms\":{},\"strokes_ms\":{},\"verify_ms\":{},\"total_ms\":{}",
        ms(t.delta),
        ms(t.compress),
        ms(t.key),
        ms(t.cipher),
        ms(t.strokes),
        ms(t.verify),
        ms(t.total())
    )
}

/// The secrets this run may use. The key file is read up front (it is
/// small and validated); the passphrase is asked for only when a pack
/// actually needs one.
struct Secrets {
    key: Option<Key>,
    pass: Option<String>,
}

impl Secrets {
    fn from_args(args: &Args) -> Result<Secrets, PackError> {
        let path = args
            .key_file
            .clone()
            .or_else(|| std::env::var(KEY_FILE_ENV).ok().filter(|p| !p.is_empty()));
        let key = match path {
            // A key file that can't be read is a key problem, not an i/o one.
            Some(p) => Some(Key::from_key_file(
                &read_limited(&p, MAX_KEY_FILE_BYTES)
                    .map_err(|e| PackError::Passphrase(format!("cannot read key file: {e}")))?,
            )?),
            None => None,
        };
        Ok(Secrets { key, pass: None })
    }

    /// True when the caller supplied a secret, so packs must be encrypted.
    fn expects_encrypted(&self) -> bool {
        self.key.is_some()
            || self.pass.is_some()
            || std::env::var(PASSPHRASE_ENV).is_ok_and(|p| !p.is_empty())
    }

    /// The secret for a new encrypted pack: the key file if given.
    fn for_new_pack(&mut self) -> Result<Secret<'_>, PackError> {
        if self.key.is_none() && self.pass.is_none() {
            self.pass = Some(passphrase(true)?);
        }
        Ok(match (&self.key, &self.pass) {
            (Some(k), _) => Secret::Key(k),
            (None, Some(p)) => Secret::Passphrase(p),
            (None, None) => unreachable!("set above"),
        })
    }

    /// The secret an existing pack says it needs.
    fn for_pack(&mut self, bytes: &[u8]) -> Result<Option<Secret<'_>>, PackError> {
        match Packer::needs(bytes) {
            // A secret was supplied, so an encrypted pack is expected. The
            // flags are only authenticated inside an encrypted pack: a pack
            // that merely claims to be plain may have had its encryption
            // stripped. Fail closed instead of "unpacking" ciphertext.
            Needs::Nothing if self.expects_encrypted() => Err(PackError::Format(
                "pack is not encrypted but a key or passphrase was given: refused (encryption may have been stripped)".into(),
            )),
            Needs::Nothing => Ok(None),
            Needs::KeyFile => match &self.key {
                Some(k) => Ok(Some(Secret::Key(k))),
                None => Err(PackError::Passphrase(format!(
                    "this pack was made with a key file: give --key-file or {KEY_FILE_ENV}"
                ))),
            },
            Needs::Passphrase => {
                if self.pass.is_none() {
                    self.pass = Some(passphrase(false)?);
                }
                Ok(self.pass.as_deref().map(Secret::Passphrase))
            }
        }
    }
}

/// Refuses rollback: a pack older than `min` (or one whose release can't be
/// trusted because it isn't encrypted) is never written out.
fn check_release(bytes: &[u8], release: u64, min: u64) -> Result<(), PackError> {
    if min == 0 {
        return Ok(());
    }
    if Packer::needs(bytes) == Needs::Nothing {
        return Err(PackError::Rollback(
            "--min-release needs an encrypted pack (its release can't be trusted)".into(),
        ));
    }
    if release < min {
        return Err(PackError::Rollback(format!(
            "release {release} is older than {min}"
        )));
    }
    Ok(())
}

/// Reads the version stored in a full pack, for use as a delta base.
fn load_base(packer: &Packer, path: &str, secrets: &mut Secrets) -> Result<Vec<u8>, PackError> {
    let bytes = decode_stroke_file(path)?;
    if Packer::is_delta(&bytes) {
        return Err(PackError::WrongBase(
            "--base must be a full pack, not a delta".into(),
        ));
    }
    let secret = secrets.for_pack(&bytes)?;
    Ok(packer.unpack_bytes_with_base(&bytes, None, secret)?.0)
}

/// Writes a new random key. Never replaces an existing file: losing a key
/// loses every pack made with it. On Unix the file is readable by its owner
/// only; on Windows it inherits the folder's permissions, so keep it in a
/// private folder.
fn keygen(path: &str) -> Result<(), PackError> {
    let key = Key::generate()?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(key.to_key_file().as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Writes a new signing key pair: the private file (0600 on Unix) for the
/// build server, the public file for devices. Never overwrites either.
fn sign_keygen(private: &str, public: &str, scheme: Scheme) -> Result<(), PackError> {
    for p in [private, public] {
        if Path::new(p).exists() {
            return Err(PackError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{p} already exists"),
            )));
        }
    }
    let key = SignKey::generate(scheme)?;
    let write = |path: &str, text: &str, private: bool| -> Result<(), PackError> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut file = opts.open(path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    };
    write(private, &key.to_key_file(), true)?;
    write(public, &key.verify_key().to_key_file(), false)
}

/// A key file named by an option, else by an environment variable.
fn key_path(option: &Option<String>, env: &str) -> Option<String> {
    option
        .clone()
        .or_else(|| std::env::var(env).ok().filter(|p| !p.is_empty()))
}

/// Signing and verify key files (a hybrid public key is ~4 KB). Wiped from
/// memory when dropped: the signing file holds private seeds.
fn load_key_text(path: &str, what: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, PackError> {
    read_limited(path, MAX_SIGN_KEY_FILE_BYTES)
        .map(zeroize::Zeroizing::new)
        .map_err(|e| PackError::Passphrase(format!("cannot read {what}: {e}")))
}

fn run(args: &Args) -> Result<(), PackError> {
    let gz = Gzip::default();
    let signer = match (
        args.command.as_str(),
        key_path(&args.sign_key, SIGN_KEY_ENV),
    ) {
        ("pack" | "manifest" | "root-sign", Some(p)) => Some(SignKey::from_key_file(
            &load_key_text(&p, "signing key file")?,
        )?),
        _ => None,
    };
    let verifier = match (
        args.command.as_str(),
        key_path(&args.verify_key, VERIFY_KEY_ENV),
    ) {
        ("unpack" | "slot-install", Some(p)) => Some(VerifyKey::from_key_file(&load_key_text(
            &p,
            "verify key file",
        )?)?),
        _ => None,
    };
    let packer = Packer {
        codec: if args.packed {
            &PackedStrokes
        } else {
            &ByteStrokes
        },
        compressor: &gz,
        deriver: &Pbkdf2,
        sealer: &AesGcm,
        iterations: pack::default_iterations(),
        min_iterations: pack::default_iterations(),
        signer: signer.as_ref(),
        verifier: verifier.as_ref(),
        suite: args.hash.unwrap_or_default(),
        // `pack --base` reads the base at the output's own suite at most: an
        // operator who asks for `--hash sha256` (older devices) may build on a
        // SHA-256 base, while the default output still refuses a weaker base.
        min_suite: args.min_hash.unwrap_or_else(|| {
            let floor = HashSuite::default();
            match (args.command.as_str(), args.hash) {
                ("pack", Some(out)) => out.min(floor),
                _ => floor,
            }
        }),
    };
    let opts = Options {
        compress: args.compress,
        encrypt: args.encrypt,
        release: args.release,
    };
    if args.command == "sign-keygen" {
        let scheme = if args.classic {
            Scheme::Ed25519
        } else if args.ml_dsa_87 {
            Scheme::Hybrid87
        } else if args.pure_ml_dsa_87 {
            Scheme::MlDsa87
        } else {
            Scheme::Hybrid
        };
        sign_keygen(&args.paths[0], &args.paths[1], scheme)?;
        log::info(&format!(
            "\"msg\":\"signing keys written\",\"scheme\":\"{}\",\"private\":{},\"public\":{}",
            scheme.name(),
            log::json_str(&args.paths[0]),
            log::json_str(&args.paths[1])
        ));
        return Ok(());
    }
    if args.command == "keygen" {
        keygen(&args.paths[0])?;
        log::info(&format!(
            "\"msg\":\"key written\",\"path\":{}",
            log::json_str(&args.paths[0])
        ));
        return Ok(());
    }
    if args.command == "convert" {
        // Re-encodes the strokes only: the pack bytes, and so their MAC and
        // signatures, are unchanged. No secret is read.
        let bytes = decode_stroke_file(&args.paths[0])?;
        let out = if args.packed {
            PackedStrokes.encode(&bytes)
        } else {
            ByteStrokes.encode(&bytes)
        };
        write_atomic(&args.paths[1], &out, args.force)?;
        log::info(&format!(
            "\"msg\":\"converted\",\"form\":\"{}\",\"pack_bytes\":{},\"out_bytes\":{}",
            form_name(args.packed),
            bytes.len(),
            out.len()
        ));
        return Ok(());
    }
    if args.command == "manifest" {
        let signer = signer.as_ref().ok_or_else(|| {
            PackError::Passphrase(format!(
                "manifest needs a signing key: --sign-key or {SIGN_KEY_ENV}"
            ))
        })?;
        return write_manifest(args, signer);
    }
    match args.command.as_str() {
        "root" => return write_root(args),
        "root-sign" => {
            let signer = signer.as_ref().ok_or_else(|| {
                PackError::Passphrase(format!(
                    "root-sign needs a signing key: --sign-key or {SIGN_KEY_ENV}"
                ))
            })?;
            return sign_root(args, signer);
        }
        "trust" => return update_trust(args),
        _ => {}
    }
    let mut secrets = Secrets::from_args(args)?;
    let (binding, previous) = binding_for(args, secrets.key.as_ref())?;
    if args.command == "seal" {
        return seal(args, &secrets, &binding, previous.as_ref());
    }
    if args.command.starts_with("slot-") {
        return run_slot(args, &packer, verifier.as_ref(), &mut secrets, &binding);
    }
    if let Some(manifest_path) = &args.manifest {
        let anchor = anchor_for(args, verifier.as_ref())?;
        return unpack_with_manifest(
            args,
            &packer,
            &anchor,
            manifest_path,
            &mut secrets,
            &binding,
        );
    }
    match args.command.as_str() {
        "pack" => {
            let data = read_limited(&args.paths[0], MAX_FILE_BYTES)?;
            let base = match &args.base {
                Some(path) => Some(load_base(&packer, path, &mut secrets)?),
                None => None,
            };
            let secret = if opts.encrypt {
                Some(secrets.for_new_pack()?)
            } else {
                None
            };
            let keyed = matches!(secret, Some(Secret::Key(_)));
            let (strokes, t) = packer.pack_with_base(&data, base.as_deref(), opts, secret)?;
            write_atomic(&args.paths[1], &strokes, args.force)?;
            log::info(&format!(
                "\"msg\":\"packed\",\"form\":\"{}\",\"hash\":\"{}\",\"in_bytes\":{},\"out_bytes\":{},\"compressed\":{},\"encrypted\":{},\"key_file\":{},\"delta\":{},\"signed\":{},\"signature_scheme\":\"{}\",{}",
                form_name(args.packed),
                packer.suite.name(),
                data.len(),
                strokes.len(),
                opts.compress,
                opts.encrypt,
                keyed,
                base.is_some(),
                signer.is_some(),
                signer.as_ref().map_or("none", |s| s.scheme().name()),
                timing_fields(&t)
            ));
        }
        "unpack" => {
            // Stream the stroke file: memory is bounded by the decoded pack
            // size (MAX_PACK_BYTES), not by however large the input file is.
            let bytes = decode_stroke_file(&args.paths[0])?;
            let base = match &args.base {
                Some(path) => Some(load_base(&packer, path, &mut secrets)?),
                None => None,
            };
            let secret = secrets.for_pack(&bytes)?;
            let (data, t) = packer.unpack_bytes_with_base(&bytes, base.as_deref(), secret)?;
            // The header is authenticated now, so its release number is real.
            let release = Packer::release_of(&bytes);
            check_release(&bytes, release, args.min_release)?;
            write_atomic(&args.paths[1], &data, args.force)?;
            log::info(&format!(
                "\"msg\":\"unpacked\",\"hash\":\"{}\",\"out_bytes\":{},\"release\":{},\"signature\":\"{}\",\"signature_scheme\":\"{}\",\"verify_key_scheme\":\"{}\",{}",
                Packer::suite_of(&bytes).map_or("none", HashSuite::name),
                data.len(),
                release,
                match (Packer::is_signed(&bytes), verifier.is_some()) {
                    (true, true) => "verified",
                    (true, false) => "unchecked",
                    (false, _) => "none",
                },
                Packer::signature_scheme(&bytes).map_or("none", Scheme::name),
                verifier.as_ref().map_or("none", |v| v.scheme().name()),
                timing_fields(&t)
            ));
        }
        "bench" => {
            let data = read_limited(&args.paths[0], MAX_FILE_BYTES)?;
            if opts.encrypt && secrets.key.is_none() {
                secrets.pass = Some(passphrase(false)?);
            }
            let secret = if opts.encrypt {
                Some(secrets.for_new_pack()?)
            } else {
                None
            };
            let (strokes, tp) = packer.pack(&data, opts, secret)?;
            let (back, tu) = packer.unpack(&strokes, secret)?;
            if back != data {
                return Err(PackError::Format("round trip mismatch".into()));
            }
            log::info(&format!(
                "\"msg\":\"bench\",\"form\":\"{}\",\"in_bytes\":{},\"strokes_bytes\":{},\"identical\":true,\"pack\":{{{}}},\"unpack\":{{{}}}",
                form_name(args.packed),
                data.len(),
                strokes.len(),
                timing_fields(&tp),
                timing_fields(&tu)
            ));
        }
        _ => unreachable!("validated in parse_args"),
    }
    Ok(())
}

/// manifest: hashes each named pack (decoded bytes, no key needed), lists
/// it with the release from its header, and signs the list once.
fn write_manifest(args: &Args, signer: &SignKey) -> Result<(), PackError> {
    let now = manifest::SystemClock.now_unix()?;
    let expires = now
        .checked_add(args.expires_in)
        .ok_or_else(|| PackError::Format("expiry overflows".into()))?;
    let mut entries = Vec::with_capacity(args.paths.len() - 1);
    for spec in &args.paths[1..] {
        let (name, path) = spec.split_once('=').expect("checked in parse_args");
        entries.push(manifest::Entry::for_pack(name, &decode_stroke_file(path)?)?);
    }
    let m = manifest::Manifest::build(args.manifest_version, expires, entries)?;
    if args.merkle {
        return write_merkle(args, signer, &m);
    }
    let bytes = m.to_signed_bytes(signer)?;
    let out = if args.packed {
        PackedStrokes.encode(&bytes)
    } else {
        ByteStrokes.encode(&bytes)
    };
    write_atomic(&args.paths[0], &out, args.force)?;
    log::info(&format!(
        "\"msg\":\"manifest written\",\"form\":\"{}\",\"hash\":\"{}\",\"entries\":{},\"manifest_version\":{},\"expires\":{},\"manifest_bytes\":{},\"out_bytes\":{},\"signature_scheme\":\"{}\",\"manifest_hash\":\"{}\"",
        form_name(args.packed),
        m.suite().name(),
        m.entries.len(),
        m.version,
        m.expires,
        bytes.len(),
        out.len(),
        signer.scheme().name(),
        manifest::hex(m.suite().digest(&bytes).as_bytes())
    ));
    Ok(())
}

/// manifest --merkle: signs the tree root once and writes one proof file per
/// pack, `<folder>/<name>.spp`. Names are validated (no `..`, no leading `/`
/// or `.`, only `A-Za-z0-9._-/`), so every file stays inside the folder.
fn write_merkle(args: &Args, signer: &SignKey, m: &manifest::Manifest) -> Result<(), PackError> {
    let dir = Path::new(&args.paths[0]);
    let (root, proofs) = merkle::build_proofs(m, signer)?;
    let (mut smallest, mut largest) = (usize::MAX, 0);
    for (name, bytes) in &proofs {
        manifest::validate_name(name.as_bytes())?;
        let target = dir.join(format!("{name}.spp"));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let out = if args.packed {
            PackedStrokes.encode(bytes)
        } else {
            ByteStrokes.encode(bytes)
        };
        smallest = smallest.min(out.len());
        largest = largest.max(out.len());
        write_atomic(&target.to_string_lossy(), &out, args.force)?;
    }
    log::info(&format!(
        "\"msg\":\"manifest written\",\"manifest_form\":\"merkle\",\"form\":\"{}\",\"hash\":\"{}\",\"entries\":{},\"manifest_version\":{},\"expires\":{},\"proof_out_bytes_min\":{},\"proof_out_bytes_max\":{},\"signature_scheme\":\"{}\",\"merkle_root\":\"{}\"",
        form_name(args.packed),
        m.suite().name(),
        m.entries.len(),
        m.version,
        m.expires,
        smallest,
        largest,
        signer.scheme().name(),
        manifest::hex(root.as_bytes())
    ));
    Ok(())
}

/// A pack that passed every manifest check and decrypted, not yet written
/// anywhere. The caller saves `new_state` before it installs the data.
struct Accepted {
    /// The pack exactly as received (decoded from strokes, still encrypted).
    bytes: Vec<u8>,
    data: Vec<u8>,
    release: u64,
    manifest_version: u64,
    new_state: device::DeviceState,
    /// The generation of the state file as loaded (sealed files only).
    state_generation: u64,
    /// Log fields describing the checks (never a key or the data).
    fields: String,
}

/// What a caller of `verify_manifest_pack` will do with the pack.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// unpack --manifest: write the data out.
    Unpack,
    /// slot-install: keep the encrypted pack in a slot. Only a full pack
    /// sealed with the device key file can be re-checked at every start.
    Slot,
}

/// unpack --manifest: the manifest is checked first (signature, structure,
/// expiry, version), then the pack must be listed, byte for byte, under
/// --name. A pack that also carries its own signature must pass the verify
/// key too (so a hybrid device still never accepts an Ed25519-only one).
fn unpack_with_manifest(
    args: &Args,
    packer: &Packer,
    anchor: &Anchor,
    manifest_path: &str,
    secrets: &mut Secrets,
    binding: &binding::Binding,
) -> Result<(), PackError> {
    let state_path = Path::new(args.state.as_deref().expect("checked in parse_args"));
    let a = verify_manifest_pack(
        args,
        packer,
        anchor,
        manifest_path,
        secrets,
        binding,
        Use::Unpack,
    )?;
    // Remember the version before installing: if writing the output fails,
    // the same manifest is still accepted next time (equal versions pass),
    // but an older one never is again.
    binding.save_state(state_path, a.new_state, a.state_generation)?;
    write_atomic(&args.paths[1], &a.data, args.force)?;
    log::info(&format!("\"msg\":\"unpacked\",{}", a.fields));
    Ok(())
}

/// The checks shared by unpack --manifest and slot-install. Changes nothing
/// on disk.
fn verify_manifest_pack(
    args: &Args,
    packer: &Packer,
    anchor: &Anchor,
    manifest_path: &str,
    secrets: &mut Secrets,
    binding: &binding::Binding,
    using: Use,
) -> Result<Accepted, PackError> {
    let name = args.name.as_deref().expect("checked in parse_args");
    let state_path = Path::new(args.state.as_deref().expect("checked in parse_args"));
    let start = std::time::Instant::now();
    let (state, state_generation) = binding.load_state(state_path)?;
    let clock = device::FloorClock {
        clock: &manifest::SystemClock,
        floor: device::floor_of(state, args.start_time),
    };
    let manifest_bytes = decode_stroke_file_max(manifest_path, manifest::MAX_MANIFEST_BYTES)?;
    // The weakest hash suite accepted: --min-hash, raised to the trusted
    // root's own suite (a SHA-384 root never accepts SHA-256 manifests).
    let min_suite = match anchor {
        Anchor::Root(root) => packer.min_suite.max(root.root.hash),
        Anchor::Key(_) => packer.min_suite,
    };
    let policy = manifest::Policy {
        min_version: state.manifest_version.max(args.min_manifest_version),
        min_suite,
    };
    // The keys that may sign for this name: the one verify key, or the keys
    // of the trusted root's roles that cover it (the root must be current).
    let candidates: Vec<(&VerifyKey, Option<&str>)> = match anchor {
        Anchor::Key(k) => vec![(*k, None)],
        Anchor::Root(root) => {
            root.check_current(&clock)?;
            let keys: Vec<_> = root
                .signers_for(name)
                .into_iter()
                .map(|(k, role)| (k, Some(role)))
                .collect();
            if keys.is_empty() {
                return Err(PackError::Signature(format!(
                    "no role in trust root {} may sign for {name}",
                    root.root.version
                )));
            }
            keys
        }
    };
    // A Merkle proof (one entry and its path to a signed root) or a list.
    // Each candidate key is tried; any failure other than a signature that
    // doesn't verify (expiry, version, structure) is final.
    let merkle_form = merkle::is_proof(&manifest_bytes);
    let mut found = None;
    let mut last_error = None;
    for (key, role) in candidates {
        let attempt = if merkle_form {
            merkle::verify_proof(&manifest_bytes, key, policy, &clock)
        } else {
            manifest::verify(&manifest_bytes, key, policy, &clock)
        };
        match attempt {
            Ok(v) => {
                found = Some((key, role, v));
                break;
            }
            Err(e @ PackError::Signature(_)) => last_error = Some(e),
            Err(e) => return Err(e),
        }
    }
    let (verifier, role, verified) = match found {
        Some(f) => f,
        None => return Err(last_error.expect("at least one candidate was tried")),
    };
    let now = clock.now_unix()?;
    let bytes = decode_stroke_file(&args.paths[0])?;
    let entry = verified.authorize(name, &bytes, args.min_release)?;
    let manifest_time = start.elapsed();
    let release = entry.release;
    if using == Use::Slot {
        if Packer::is_delta(&bytes) {
            return Err(PackError::WrongBase(
                "a slot holds a full pack, not a delta".into(),
            ));
        }
        if Packer::needs(&bytes) != Needs::KeyFile {
            return Err(PackError::Passphrase(
                "slot-install needs a pack encrypted with the device key file".into(),
            ));
        }
    }
    let pack_signed = Packer::is_signed(&bytes);
    let covered = Packer {
        verifier: if pack_signed { Some(verifier) } else { None },
        min_suite,
        ..*packer
    };
    let secret = secrets.for_pack(&bytes)?;
    let (data, mut t) = covered.unpack_bytes_with_base(&bytes, None, secret)?;
    t.verify += manifest_time;
    let new_state = state.after_accepting(verified.manifest.version, now);
    let fields = format!(
        "\"hash\":\"{}\",\"out_bytes\":{},\"release\":{},\"signature\":\"verified\",\"signature_scheme\":\"{}\",\"verify_key_scheme\":\"{}\",\"authenticated_by\":\"manifest\",\"manifest_form\":\"{}\",\"name\":{},\"manifest_version\":{},\"manifest_expires\":{},\"state_manifest_version\":{},\"time_floor\":{},\"pack_signed\":{},\"binding\":\"{}\",\"profile\":\"{}\",{}{}",
        verified.manifest.suite().name(),
        data.len(),
        release,
        verified.scheme.name(),
        verifier.scheme().name(),
        if merkle_form { "merkle" } else { "list" },
        log::json_str(name),
        verified.manifest.version,
        verified.manifest.expires,
        new_state.manifest_version,
        new_state.time_floor,
        pack_signed,
        binding.mode(),
        binding.profile(),
        match (anchor, role) {
            (Anchor::Root(root), Some(role)) => format!(
                "\"trust_root_version\":{},\"role\":{},",
                root.root.version,
                log::json_str(role)
            ),
            _ => String::new(),
        },
        timing_fields(&t)
    );
    Ok(Accepted {
        bytes,
        data,
        release,
        manifest_version: verified.manifest.version,
        new_state,
        state_generation,
        fields,
    })
}

/// What a device trusts for manifests: one verify key, or a trust root.
enum Anchor<'a> {
    Key(&'a VerifyKey),
    Root(trust::SignedRoot),
}

fn anchor_for<'a>(args: &Args, verifier: Option<&'a VerifyKey>) -> Result<Anchor<'a>, PackError> {
    match (&args.trust, verifier) {
        (Some(_), Some(_)) => Err(PackError::Signature(format!(
            "give --trust or a verify key ({VERIFY_KEY_ENV}), not both"
        ))),
        (Some(path), None) => Ok(Anchor::Root(load_root(path)?)),
        (None, Some(v)) => Ok(Anchor::Key(v)),
        (None, None) => Err(PackError::Signature(format!(
            "--manifest needs a trusted root (--trust) or a verify key: --verify-key or {VERIFY_KEY_ENV}"
        ))),
    }
}

/// slot-*: A/B install (see `slots`). Every command holds the slots lock
/// from start to end, and needs the device key file: slots hold packs sealed
/// with it, and the record's MAC key is derived from it.
fn run_slot(
    args: &Args,
    packer: &Packer,
    verifier: Option<&VerifyKey>,
    secrets: &mut Secrets,
    binding: &binding::Binding,
) -> Result<(), PackError> {
    let Some(pack_key) = &secrets.key else {
        return Err(PackError::Passphrase(format!(
            "{} needs the device key file: --key-file or {KEY_FILE_ENV}",
            args.command
        )));
    };
    let dir = slots::SlotDir::lock(Path::new(
        args.slots.as_deref().expect("checked in parse_args"),
    ))?;
    let store = binding::Records::new(dir, pack_key, binding);
    let record = store.load(pack_key)?;
    match args.command.as_str() {
        "slot-install" => slot_install(args, packer, verifier, secrets, &store, binding, record),
        "slot-start" => {
            let key = secrets.key.as_ref().expect("checked above");
            slot_start(args, packer, key, &store, record)
        }
        "slot-commit" => {
            let key = secrets.key.as_ref().expect("checked above");
            slot_commit(packer, key, &store, record)
        }
        "slot-abort" => {
            let next = record.abort()?;
            store.save(&next)?;
            let failed = record.trial.map_or("none", |t| t.slot.name());
            log::info(&format!(
                "\"msg\":\"slot trial aborted\",\"slot\":\"{failed}\",\"committed\":{},\"floor\":{},\"generation\":{}",
                slot_json(next.committed),
                next.floor,
                next.generation
            ));
            Ok(())
        }
        "slot-status" => {
            let mut out = io::stdout();
            writeln!(out, "{}", status_json(&record))?;
            Ok(out.flush()?)
        }
        "slot-verify" => {
            let key = secrets.key.as_ref().expect("checked above");
            slot_verify(packer, key, &store.dir, &record)
        }
        _ => unreachable!("validated in parse_args"),
    }
}

fn slot_json(s: Option<slots::SlotId>) -> String {
    s.map_or("null".into(), |s| format!("\"{}\"", s.name()))
}

/// slot-status: the record, as JSON. Public facts only: no key, and not the
/// hash of the unpacked data (it would let anyone confirm a guess of it).
fn status_json(r: &slots::Record) -> String {
    let trial = match r.trial {
        Some(t) => format!(
            "{{\"slot\":\"{}\",\"attempts_left\":{},\"attempts_used\":{}}}",
            t.slot.name(),
            t.attempts_left,
            t.attempts_used
        ),
        None => "null".into(),
    };
    let slot = |s: slots::SlotId| {
        let i = r.slot(s);
        format!(
            "\"{}\":{{\"status\":\"{}\",\"release\":{},\"manifest_version\":{},\"pack_sha384\":\"{}\"}}",
            s.name(),
            i.status.name(),
            i.release,
            i.manifest_version,
            slots::hex(&i.pack_hash)
        )
    };
    format!(
        "{{\"format\":1,\"generation\":{},\"committed\":{},\"floor\":{},\"trial\":{},\"slots\":{{{},{}}}}}",
        r.generation,
        slot_json(r.committed),
        r.floor,
        trial,
        slot(slots::SlotId::A),
        slot(slots::SlotId::B)
    )
}

/// slot-install: every check of unpack --manifest, then the pack, still
/// encrypted, goes into the slot that is not committed and becomes the
/// trial. Order: the new record is computed first (so a release below the
/// floor changes nothing), then the device state, the pack and the record
/// are written. A crash between them leaves a record that doesn't match the
/// slot's pack: that trial then fails its check and the committed slot runs.
fn slot_install(
    args: &Args,
    packer: &Packer,
    verifier: Option<&VerifyKey>,
    secrets: &mut Secrets,
    store: &binding::Records,
    binding: &binding::Binding,
    record: slots::Record,
) -> Result<(), PackError> {
    let manifest_path = args.manifest.as_deref().expect("checked in parse_args");
    let state_path = Path::new(args.state.as_deref().expect("checked in parse_args"));
    let anchor = anchor_for(args, verifier)?;
    let a = verify_manifest_pack(
        args,
        packer,
        &anchor,
        manifest_path,
        secrets,
        binding,
        Use::Slot,
    )?;
    // The header is authenticated now; the manifest must list the same release.
    let header_release = Packer::release_of(&a.bytes);
    if header_release != a.release {
        return Err(PackError::Rollback(format!(
            "pack header release {header_release} differs from the manifest's {}",
            a.release
        )));
    }
    let target = record.install_target();
    let info = slots::SlotInfo {
        status: slots::Status::Installed,
        release: a.release,
        manifest_version: a.manifest_version,
        pack_hash: slots::sha384(&a.bytes),
        plain_hash: slots::sha384(&a.data),
    };
    let attempts = match args.attempts {
        0 => slots::DEFAULT_ATTEMPTS,
        n => n,
    };
    let next = record.install(info, attempts)?;
    binding.save_state(state_path, a.new_state, a.state_generation)?;
    store.dir.write_pack(target, &a.bytes)?;
    store.save(&next)?;
    log::info(&format!(
        "\"msg\":\"slot installed\",\"slot\":\"{}\",\"attempts\":{},\"committed\":{},\"floor\":{},\"generation\":{},\"pack_sha384\":\"{}\",{}",
        target.name(),
        attempts,
        slot_json(next.committed),
        next.floor,
        next.generation,
        slots::hex(&info.pack_hash),
        a.fields
    ));
    Ok(())
}

/// Re-checks a slot against the record, and returns its data: the pack
/// file's hash, a full key-file pack, AES-GCM with the key, the release in
/// the authenticated header (the record's, and at least the floor), and the
/// hash of the data.
fn verify_slot(
    dir: &slots::SlotDir,
    r: &slots::Record,
    s: slots::SlotId,
    packer: &Packer,
    key: &Key,
) -> Result<Vec<u8>, PackError> {
    let info = r.slot(s);
    if info.status != slots::Status::Installed {
        return Err(PackError::NoValidSlot(format!(
            "slot {} is {}",
            s.name(),
            info.status.name()
        )));
    }
    let bytes = read_limited(&dir.pack_path(s).to_string_lossy(), MAX_PACK_BYTES)?;
    if slots::sha384(&bytes) != info.pack_hash {
        return Err(PackError::Format(format!(
            "slot {} pack does not match the record",
            s.name()
        )));
    }
    if Packer::is_delta(&bytes) || Packer::needs(&bytes) != Needs::KeyFile {
        return Err(PackError::Format(format!(
            "slot {} does not hold a full key-file pack",
            s.name()
        )));
    }
    // The record, not a signature, vouches for the slot: it was checked
    // against the manifest at install, and the record's MAC covers its hash.
    let sealed_only = Packer {
        verifier: None,
        ..*packer
    };
    let (data, _) = sealed_only.unpack_bytes_with_base(&bytes, None, Some(Secret::Key(key)))?;
    let release = Packer::release_of(&bytes);
    if release != info.release || release < r.floor {
        return Err(PackError::Rollback(format!(
            "slot {} holds release {release}, the record says {} (floor {})",
            s.name(),
            info.release,
            r.floor
        )));
    }
    if slots::sha384(&data) != info.plain_hash {
        return Err(PackError::Format(format!(
            "slot {} data does not match the record",
            s.name()
        )));
    }
    Ok(data)
}

/// slot-start: picks the slot, saves the record (so the start counts even
/// if what runs next crashes or hangs), re-checks the slot, and writes its
/// data. A trial that fails its check is marked failed and the committed
/// slot runs instead; if that fails too, nothing runs (no_valid_slot).
fn slot_start(
    args: &Args,
    packer: &Packer,
    key: &Key,
    store: &binding::Records,
    mut record: slots::Record,
) -> Result<(), PackError> {
    let (data, choice) = loop {
        let (next, choice) = record.start()?;
        if record.trial.is_some() && !choice.trial {
            log::warn(&format!(
                "\"msg\":\"slot trial out of starts\",\"slot\":\"{}\",\"fallback\":\"{}\"",
                record.trial.map_or("none", |t| t.slot.name()),
                choice.slot.name()
            ));
        }
        store.save(&next)?;
        match verify_slot(&store.dir, &next, choice.slot, packer, key) {
            Ok(data) => {
                record = next;
                break (data, choice);
            }
            Err(e) if choice.trial => {
                log::warn(&format!(
                    "\"msg\":\"slot trial failed its check\",\"slot\":\"{}\",\"error\":{}",
                    choice.slot.name(),
                    log::json_str(&e.to_string())
                ));
                record = next.trial_failed();
                store.save(&record)?;
            }
            Err(e) => {
                return Err(PackError::NoValidSlot(format!(
                    "the committed slot {} fails its check ({e})",
                    choice.slot.name()
                )));
            }
        }
    };
    write_atomic(&args.paths[0], &data, args.force)?;
    let info = record.slot(choice.slot);
    log::info(&format!(
        "\"msg\":\"slot started\",\"slot\":\"{}\",\"trial\":{},\"release\":{},\"attempts_left\":{},\"committed\":{},\"floor\":{},\"generation\":{},\"out_bytes\":{}",
        choice.slot.name(),
        choice.trial,
        info.release,
        record.trial.map_or(0, |t| t.attempts_left),
        slot_json(record.committed),
        record.floor,
        record.generation,
        data.len()
    ));
    Ok(())
}

/// slot-verify: a pre-flight check that changes nothing (no start is used,
/// the generation stays). Re-proves the committed slot and the trial, if
/// any, exactly as slot-start would, and prints the result as JSON. Clean
/// means the record verifies, a committed slot exists and every slot that
/// could run passes; anything else exits no_valid_slot.
fn slot_verify(
    packer: &Packer,
    key: &Key,
    dir: &slots::SlotDir,
    record: &slots::Record,
) -> Result<(), PackError> {
    let check = |s: Option<slots::SlotId>| -> (String, bool) {
        let Some(s) = s else {
            return ("null".into(), true);
        };
        let release = record.slot(s).release;
        match verify_slot(dir, record, s, packer, key) {
            Ok(_) => (
                format!(
                    "{{\"slot\":\"{}\",\"release\":{release},\"ok\":true}}",
                    s.name()
                ),
                true,
            ),
            Err(e) => (
                format!(
                    "{{\"slot\":\"{}\",\"release\":{release},\"ok\":false,\"code\":\"{}\",\"error\":{}}}",
                    s.name(),
                    e.exit_code().1,
                    log::json_str(&e.to_string())
                ),
                false,
            ),
        }
    };
    let (committed, committed_ok) = check(record.committed);
    let (trial, trial_ok) = check(record.trial.map(|t| t.slot));
    let clean = record.committed.is_some() && committed_ok && trial_ok;
    let mut out = io::stdout();
    writeln!(
        out,
        "{{\"format\":1,\"clean\":{clean},\"generation\":{},\"floor\":{},\"committed\":{committed},\"trial\":{trial}}}",
        record.generation, record.floor
    )?;
    out.flush()?;
    log::info(&format!(
        "\"msg\":\"slots verified\",\"clean\":{clean},\"committed_ok\":{},\"trial_ok\":{},\"generation\":{}",
        record.committed.is_some() && committed_ok,
        trial_ok,
        record.generation
    ));
    if clean {
        Ok(())
    } else {
        Err(PackError::NoValidSlot(match record.committed {
            None => "no committed slot".into(),
            Some(_) if !committed_ok => "the committed slot fails its check".into(),
            Some(_) => "the trial slot fails its check".into(),
        }))
    }
}

/// slot-commit: the caller's health check passed. The trial must have been
/// started, and is re-checked first: a trial whose slot no longer verifies
/// is marked failed instead of committed.
fn slot_commit(
    packer: &Packer,
    key: &Key,
    store: &binding::Records,
    record: slots::Record,
) -> Result<(), PackError> {
    let next = record.commit()?;
    let slot = record.trial.expect("commit needs a trial").slot;
    if let Err(e) = verify_slot(&store.dir, &record, slot, packer, key) {
        store.save(&record.trial_failed())?;
        return Err(PackError::NoValidSlot(format!(
            "the trial slot {} fails its check ({e}); it was marked failed",
            slot.name()
        )));
    }
    store.save(&next)?;
    log::info(&format!(
        "\"msg\":\"slot committed\",\"slot\":\"{}\",\"floor\":{},\"generation\":{}",
        slot.name(),
        next.floor,
        next.generation
    ));
    Ok(())
}

/// The device binding of this run (see `binding`): the device secret (a key
/// file from --device-key or STROKEPACK_DEVICE_KEY, or a hardware key from
/// --device-key-helper) and the counter, if any. For seal with both kinds,
/// the key file is returned apart: the secret the device moves away from.
fn binding_for(
    args: &Args,
    pack_key: Option<&Key>,
) -> Result<(binding::Binding, Option<binding::DeviceSecret>), PackError> {
    let binds = (args.command == "unpack" && args.manifest.is_some())
        || args.command.starts_with("slot-")
        || args.command == "seal";
    if !binds {
        return Ok((binding::Binding::default(), None));
    }
    let declared = profile::Profile::declared(args.profile)?;
    let key_file = match key_path(&args.device_key, binding::DEVICE_KEY_ENV) {
        Some(p) => Some(binding::DeviceKey::from_file(&p)?),
        None => None,
    };
    let (device, previous) = match (&args.device_key_helper, key_file) {
        (Some(h), Some(k)) if args.command == "seal" => (
            Some(binding::DeviceSecret::Hardware(binding::HardwareKey::new(
                h,
            )?)),
            Some(binding::DeviceSecret::KeyFile(k)),
        ),
        // Only from the environment here (parse_args refuses both options):
        // which key is meant is unclear, so refuse.
        (Some(_), Some(_)) => {
            return Err(PackError::Passphrase(format!(
                "--device-key-helper was given and {} is set: give one device key",
                binding::DEVICE_KEY_ENV
            )));
        }
        (Some(h), None) => (
            Some(binding::DeviceSecret::Hardware(binding::HardwareKey::new(
                h,
            )?)),
            None,
        ),
        (None, Some(k)) => (Some(binding::DeviceSecret::KeyFile(k)), None),
        (None, None) => (None, None),
    };
    let counter: Option<Box<dyn binding::Counter>> = match (
        &args.counter,
        &args.counter_helper,
        &device,
    ) {
        (None, None, _) => None,
        (_, _, None) => {
            return Err(PackError::Passphrase(format!(
                "--counter and --counter-helper need a device key: --device-key, --device-key-helper or {}",
                binding::DEVICE_KEY_ENV
            )));
        }
        (Some(p), _, Some(d)) => Some(Box::new(binding::FileCounter::new(Path::new(p), d))),
        (None, Some(h), Some(_)) => Some(Box::new(binding::HelperCounter::new(h)?)),
    };
    if let (Some(binding::DeviceSecret::KeyFile(old)), Some(p)) = (&previous, pack_key)
        && old.as_bytes() == p.as_bytes()
    {
        return Err(PackError::Passphrase(
            "the device key must not be the pack key".into(),
        ));
    }
    Ok((
        binding::Binding::new(device, counter, pack_key, declared)?,
        previous,
    ))
}

/// seal: binds a device once. The state file and the slot record are
/// sealed under the device secret (format 3, bound MAC) at this run's
/// profile, each with a new generation, and the counter is created (a file)
/// and raised to them; a missing file is created empty, so the profile holds
/// from the first run. A file already sealed is checked and left as it is,
/// unless the profile is raised. With `previous` (the old key file, when
/// moving to a hardware key), files sealed under it, and a counter file, are
/// re-sealed under the new secret; nothing that verifies under neither is
/// touched. Both files are read (raising the profile to the highest they
/// carry) before either is written, so they end at the same profile. There
/// is no unseal, and no lowering of the profile.
fn seal(
    args: &Args,
    secrets: &Secrets,
    binding: &binding::Binding,
    previous: Option<&binding::DeviceSecret>,
) -> Result<(), PackError> {
    /// What to do with one file.
    enum Plan<T> {
        Create,
        /// Sealed under this device already: (contents, generation, profile).
        Keep(T, u64, profile::Profile),
        /// Sealed (or resealed) from these contents, loaded at a generation.
        Write(&'static str, T, u64),
    }
    let Some(device) = binding.device() else {
        return Err(PackError::Passphrase(format!(
            "seal needs the device key: --device-key, --device-key-helper or {}",
            binding::DEVICE_KEY_ENV
        )));
    };
    // The counter file first: the checks below read it under the new secret.
    let mut created_counter = false;
    let mut resealed_counter = false;
    if let Some(p) = &args.counter {
        let counter = binding::FileCounter::new(Path::new(p), device);
        if let Some(old) = previous {
            resealed_counter =
                counter.reseal_from(&binding::FileCounter::new(Path::new(p), old))?;
        }
        created_counter = counter.create_if_missing()?;
    }

    // Read both.
    let state = match &args.state {
        None => None,
        Some(path) => {
            let path = Path::new(path);
            let sealed_at = "the device state is sealed at";
            let plan = match fs::read(path) {
                // A missing file is new only while its counter is 0: else
                // it was deleted, and is refused like an older copy.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    binding.check(binding::CounterName::State, 0)?;
                    Plan::Create
                }
                Err(e) => return Err(PackError::Io(e)),
                Ok(b) if b.len() > 3 && b[3] == device::SEALED => {
                    match device::DeviceState::from_sealed_bytes(&b, device.state_auth().as_ref()) {
                        Ok((st, g, p)) => {
                            binding.raise(p, sealed_at)?;
                            binding.check(binding::CounterName::State, g)?;
                            Plan::Keep(st, g, p)
                        }
                        Err(e @ PackError::Format(_)) => {
                            let Some(old) = previous else { return Err(e) };
                            let (st, g, p) = device::DeviceState::from_sealed_bytes(
                                &b,
                                old.state_auth().as_ref(),
                            )?;
                            binding.raise(p, sealed_at)?;
                            binding.check(binding::CounterName::State, g)?;
                            Plan::Write("resealed", st, g)
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(b) => Plan::Write("sealed", device::DeviceState::from_bytes(&b)?, 0),
            };
            Some((path, plan))
        }
    };
    let slots = match &args.slots {
        None => None,
        Some(dir) => {
            let Some(pack_key) = &secrets.key else {
                return Err(PackError::Passphrase(format!(
                    "seal --slots needs the pack key file: --key-file or {KEY_FILE_ENV}"
                )));
            };
            let dir = slots::SlotDir::lock(Path::new(dir))?;
            let bound = device.record_auth(pack_key);
            let sealed_at = "the slot record is sealed at";
            let plan = if !dir.has_record() {
                binding.check(binding::CounterName::Slots, 0)?;
                Plan::Create
            } else {
                match dir.load(bound.as_ref()) {
                    Ok(r) => {
                        binding.raise(r.profile, sealed_at)?;
                        binding.check(binding::CounterName::Slots, r.generation)?;
                        Plan::Keep(r, r.generation, r.profile)
                    }
                    Err(PackError::Format(_)) => {
                        // Converted only from what verifies: the old device
                        // key, or (from an unbound device) the fleet key.
                        let (r, what) = match previous
                            .map(|old| dir.load(old.record_auth(pack_key).as_ref()))
                        {
                            Some(Ok(r)) => (r, "resealed"),
                            _ => (
                                dir.load(&slots::MacKey::derive(pack_key.as_bytes()))?,
                                "sealed",
                            ),
                        };
                        binding.raise(r.profile, sealed_at)?;
                        binding.check(binding::CounterName::Slots, r.generation)?;
                        Plan::Write(what, r, r.generation)
                    }
                    Err(e) => return Err(e),
                }
            };
            Some((dir, bound, plan))
        }
    };

    // Then write both, at the profile now in force.
    let profile = binding.profile();
    let mut fields = Vec::new();
    if let Some((path, plan)) = state {
        let (what, generation) = match plan {
            Plan::Create => (
                "created",
                binding.save_state(path, device::DeviceState::default(), 0)?,
            ),
            Plan::Keep(st, g, p) if p < profile => {
                ("profile raised", binding.save_state(path, st, g)?)
            }
            Plan::Keep(_, g, _) => ("already sealed", g),
            Plan::Write(what, st, g) => (what, binding.save_state(path, st, g)?),
        };
        binding.advance(binding::CounterName::State, generation)?;
        fields.push(format!(
            "\"state\":\"{what}\",\"state_generation\":{generation}"
        ));
    }
    if let Some((dir, bound, plan)) = slots {
        let write = |r: slots::Record| -> Result<u64, PackError> {
            let next = slots::Record {
                profile,
                ..r.resealed()
            };
            dir.save(&next, bound.as_ref())?;
            Ok(next.generation)
        };
        let (what, generation) = match plan {
            Plan::Create => ("created", write(slots::Record::default())?),
            Plan::Keep(r, _, p) if p < profile => ("profile raised", write(r)?),
            Plan::Keep(_, g, _) => ("already sealed", g),
            Plan::Write(what, r, _) => (what, write(r)?),
        };
        binding.advance(binding::CounterName::Slots, generation)?;
        fields.push(format!(
            "\"slots\":\"{what}\",\"slots_generation\":{generation}"
        ));
    }
    log::info(&format!(
        "\"msg\":\"device sealed\",\"binding\":\"{}\",\"profile\":\"{profile}\",\"counter_created\":{created_counter},\"counter_resealed\":{resealed_counter},{}",
        binding.mode(),
        fields.join(",")
    ));
    Ok(())
}

/// Most newer roots one `trust` call may step through.
const MAX_TRUST_CHAIN: usize = 64;

fn load_root(path: &str) -> Result<trust::SignedRoot, PackError> {
    trust::SignedRoot::parse(&decode_stroke_file_max(path, trust::MAX_ROOT_BYTES)?)
}

fn encode_strokes(bytes: &[u8], packed: bool) -> Vec<u8> {
    if packed {
        PackedStrokes.encode(bytes)
    } else {
        ByteStrokes.encode(bytes)
    }
}

fn hex_id(id: &trust::KeyId) -> String {
    manifest::hex(id.as_bytes())
}

/// root <out> <spec>: builds an unsigned trust root from a spec file. Root
/// key holders then add signatures with root-sign, each on their own machine.
fn write_root(args: &Args) -> Result<(), PackError> {
    let spec = read_limited(&args.paths[1], 64 * 1024)?;
    let spec = std::str::from_utf8(&spec)
        .map_err(|_| PackError::Format("root spec is not UTF-8".into()))?;
    let now = manifest::SystemClock.now_unix()?;
    if now < manifest::MIN_PLAUSIBLE_UNIX {
        return Err(PackError::Expired("build clock is not set".into()));
    }
    let read_key = |path: &str| VerifyKey::from_key_file(&load_key_text(path, "verify key file")?);
    let root = trust::root_from_spec(spec, now, &read_key)?;
    let signed = trust::SignedRoot::new(root)?;
    write_atomic(
        &args.paths[0],
        &encode_strokes(&signed.to_bytes(), args.packed),
        args.force,
    )?;
    let r = &signed.root;
    let ids: Vec<String> = r
        .key_ids()
        .iter()
        .map(|id| format!("\"{}\"", hex_id(id)))
        .collect();
    log::info(&format!(
        "\"msg\":\"trust root written\",\"hash\":\"{}\",\"root_version\":{},\"expires\":{},\"threshold\":{},\"root_keys\":{},\"roles\":{},\"key_ids\":[{}],\"signatures\":0",
        r.hash.name(),
        r.version,
        r.expires,
        r.threshold,
        r.root_keys.len(),
        r.roles.len(),
        ids.join(",")
    ));
    Ok(())
}

/// root-sign <in> <out>: adds this signing key's signature to a root.
fn sign_root(args: &Args, signer: &SignKey) -> Result<(), PackError> {
    let mut root = load_root(&args.paths[0])?;
    let id = root.add_signature(signer)?;
    write_atomic(
        &args.paths[1],
        &encode_strokes(&root.to_bytes(), args.packed),
        args.force,
    )?;
    log::info(&format!(
        "\"msg\":\"trust root signed\",\"root_version\":{},\"key_id\":\"{}\",\"signatures\":{}",
        root.root.version,
        hex_id(&id),
        root.signatures.len()
    ));
    Ok(())
}

/// trust <trusted> <newer>...: moves the device's trusted root forward one
/// version at a time. Roots not newer than the trusted one are skipped;
/// each newer one must be approved by the threshold of the one before it
/// and by its own. Nothing is written unless every step passes. Expiry is
/// checked when the root is used (unpack), not here.
fn update_trust(args: &Args) -> Result<(), PackError> {
    let mut current = load_root(&args.paths[0])?;
    current.check_self()?;
    let from = current.root.version;
    let mut changed = false;
    let mut skipped = 0;
    for path in &args.paths[1..] {
        let next = load_root(path)?;
        if next.root.version <= current.root.version {
            skipped += 1;
            continue;
        }
        current.check_successor(&next)?;
        current = next;
        changed = true;
    }
    if changed {
        // Security: write the root that was checked, from memory. Reading the
        // file again here would let anyone who can swap it between the check
        // and the write install a root that was never verified (TOCTOU).
        // Parsing is strict and canonical, so these are the verified bytes.
        write_atomic(
            &args.paths[0],
            &encode_strokes(&current.to_bytes(), args.packed),
            true,
        )?;
    }
    log::info(&format!(
        "\"msg\":\"trust updated\",\"from_version\":{},\"root_version\":{},\"skipped\":{},\"changed\":{}",
        from, current.root.version, skipped, changed
    ));
    Ok(())
}

fn form_name(packed: bool) -> &'static str {
    if packed { "packed" } else { "text" }
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            log::error(&format!(
                "\"msg\":\"usage\",\"error\":{}",
                log::json_str(&e)
            ));
            eprintln!(
                "usage: strokepack pack <in> <out> [--encrypt] [--no-compress] [--force] [--base <full.spk>] [--packed] [--hash sha256|sha384|sha512]\n       strokepack unpack <in> <out|-> [--force] [--base <full.spk>] [--min-hash sha256|sha384|sha512]\n       strokepack bench <file> [--encrypt] [--packed]\n       strokepack convert <in> <out> [--packed] [--force]   (text <-> packed strokes)\n       packed strokes (5 per byte, ~5.8x smaller): pack --packed; unpack reads both\n       strokepack keygen <key-file>\n       versions: pack --release <n>, unpack --min-release <n>\n       secrets: --key-file <path> | STROKEPACK_KEY_FILE | STROKEPACK_PASSPHRASE\n       signatures: strokepack sign-keygen <private> <public> [--classic | --ml-dsa-87 | --pure-ml-dsa-87] (hybrid Ed25519 + ML-DSA-65; --ml-dsa-87 for hybrid with ML-DSA-87; --pure-ml-dsa-87 for ML-DSA-87 alone, CNSA 2.0; --classic for Ed25519 only); pack --sign-key <private> | STROKEPACK_SIGN_KEY; unpack --verify-key <public> | STROKEPACK_VERIFY_KEY\n       manifests: strokepack manifest <out> <name>=<pack>... --manifest-version <n> --expires-in <seconds> [--packed] (signing key as for pack); unpack <in> <out|-> --manifest <m> --name <name> --state <device-state> [--start-time <unix|YYYY-MM-DD>] [--min-manifest-version <n>] (needs a verify key)
       trust roots: strokepack root <out> <spec> [--packed] [--force]; root-sign <in> <out> (signing key as for pack); trust <trusted-root> <newer-root>... (device, oldest first); unpack ... --manifest <m> --trust <trusted-root> instead of a verify key
       A/B slots: strokepack slot-install <in> --slots <dir> --manifest <m> --name <name> --state <device-state> (--trust <root> | --verify-key <k>) --key-file <k> [--attempts 1-10]; slot-start <out|-> --slots <dir> --key-file <k> [--force]; slot-commit | slot-abort | slot-status | slot-verify --slots <dir> --key-file <k>
       device binding (unpack --manifest, slot-*): --device-key <k> | STROKEPACK_DEVICE_KEY | --device-key-helper <absolute path> (hardware key), [--counter <file> | --counter-helper <absolute path>], [--profile hardware|keyfile|dev | STROKEPACK_PROFILE] (refuses weaker bindings; production: hardware); strokepack seal (--device-key <k> | --device-key-helper <h> [--device-key <old k>]) [--state <device-state>] [--slots <dir> --key-file <k>] [--counter <file> | --counter-helper <path>] [--profile <p>] (once per device, and to raise the profile; no unseal)"
            );
            return ExitCode::from(error::EXIT_USAGE);
        }
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let (exit, code) = e.exit_code();
            log::error(&format!(
                "\"msg\":\"failed\",\"command\":{},\"code\":{},\"exit\":{},\"error\":{}",
                log::json_str(&args.command),
                log::json_str(code),
                exit,
                log::json_str(&e.to_string())
            ));
            ExitCode::from(exit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strokes::StrokeCodec;

    fn parse(v: &[&str]) -> Result<Args, String> {
        parse_args_from(v.iter().map(|s| s.to_string()))
    }

    /// flags 0: claims "plain, uncompressed" (what stripping encryption gives)
    const PLAIN_PACK: &[u8] = b"SPK\x01\x00ciphertext-looking bytes";

    #[test]
    fn plain_pack_refused_when_a_key_was_given() {
        let mut s = Secrets {
            key: Some(Key::generate().unwrap()),
            pass: None,
        };
        let err = s.for_pack(PLAIN_PACK).err().expect("must refuse");
        assert!(err.to_string().contains("not encrypted"));
    }

    #[test]
    fn plain_pack_refused_when_a_passphrase_was_given() {
        let mut s = Secrets {
            key: None,
            pass: Some("pass phrase".into()),
        };
        assert!(s.for_pack(PLAIN_PACK).is_err());
    }

    #[test]
    fn plain_pack_allowed_without_any_secret() {
        if std::env::var(PASSPHRASE_ENV).is_ok_and(|p| !p.is_empty()) {
            return; // a passphrase in the environment counts as a secret
        }
        let mut s = Secrets {
            key: None,
            pass: None,
        };
        assert!(matches!(s.for_pack(PLAIN_PACK), Ok(None)));
    }

    #[test]
    fn parses_commands_and_flags() {
        let a = parse(&["pack", "in.rs", "out.spk", "--encrypt", "--force"]).unwrap();
        assert_eq!(a.command, "pack");
        assert_eq!(a.paths, vec!["in.rs", "out.spk"]);
        assert!(a.encrypt && a.force && a.compress);
        assert!(
            !parse(&["pack", "a", "b", "--no-compress"])
                .unwrap()
                .compress
        );
        assert_eq!(parse(&["unpack", "a.spk", "-"]).unwrap().paths[1], "-");
        assert!(parse(&["bench", "f"]).is_ok());
    }

    #[test]
    fn rejects_bad_usage() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["explode", "a"]).is_err());
        assert!(parse(&["pack", "only-one"]).is_err());
        assert!(parse(&["unpack", "a", "b", "c"]).is_err());
        assert!(parse(&["pack", "a", "b", "--passphrase=x"]).is_err());
    }

    #[test]
    fn parses_base_option() {
        let a = parse(&["pack", "new", "out.spk", "--base", "v1.spk", "--encrypt"]).unwrap();
        assert_eq!(a.base.as_deref(), Some("v1.spk"));
        assert_eq!(a.paths, vec!["new", "out.spk"]);
        let u = parse(&["unpack", "d.spk", "-", "--base", "v1.spk"]).unwrap();
        assert_eq!(u.base.as_deref(), Some("v1.spk"));
        assert!(parse(&["pack", "a", "b"]).unwrap().base.is_none());
        // missing value, a flag as the value, given twice, or with bench
        assert!(parse(&["pack", "a", "b", "--base"]).is_err());
        assert!(parse(&["pack", "a", "b", "--base", "--force"]).is_err());
        assert!(parse(&["pack", "a", "b", "--base", "x", "--base", "y"]).is_err());
        assert!(parse(&["bench", "f", "--base", "x"]).is_err());
    }

    #[test]
    fn parses_release_options() {
        let a = parse(&["pack", "a", "b", "--encrypt", "--release", "42"]).unwrap();
        assert_eq!(a.release, 42);
        let u = parse(&["unpack", "a", "-", "--min-release", "7"]).unwrap();
        assert_eq!(u.min_release, 7);
        let max = u64::MAX.to_string();
        assert_eq!(
            parse(&["pack", "a", "b", "--encrypt", "--release", &max])
                .unwrap()
                .release,
            u64::MAX
        );
        for bad in [
            vec!["pack", "a", "b", "--encrypt", "--release"],
            vec!["pack", "a", "b", "--encrypt", "--release", "0"],
            vec!["pack", "a", "b", "--encrypt", "--release", "-1"],
            vec!["pack", "a", "b", "--encrypt", "--release", "1.5"],
            vec![
                "pack",
                "a",
                "b",
                "--encrypt",
                "--release",
                "18446744073709551616",
            ],
            vec![
                "pack",
                "a",
                "b",
                "--encrypt",
                "--release",
                "1",
                "--release",
                "2",
            ],
            vec!["pack", "a", "b", "--release", "1"], // not encrypted
            vec!["unpack", "a", "b", "--release", "1"],
            vec!["pack", "a", "b", "--encrypt", "--min-release", "1"],
            vec!["unpack", "a", "b", "--min-release", "abc"],
        ] {
            assert!(parse(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn rollback_check() {
        let enc = b"SPK\x01\x02rest";
        assert!(check_release(enc, 5, 0).is_ok(), "no minimum");
        assert!(check_release(enc, 5, 5).is_ok(), "same release");
        assert!(check_release(enc, 6, 5).is_ok(), "newer");
        assert!(check_release(enc, 4, 5).is_err(), "older");
        assert!(check_release(enc, 0, 1).is_err(), "no release number");
        assert!(
            check_release(b"SPK\x01\x01rest", 9, 1).is_err(),
            "unencrypted"
        );
    }

    #[test]
    fn parses_key_file_and_keygen() {
        let a = parse(&["pack", "a", "b", "--encrypt", "--key-file", "k.key"]).unwrap();
        assert_eq!(a.key_file.as_deref(), Some("k.key"));
        assert!(parse(&["unpack", "a", "-", "--key-file", "k"]).is_ok());
        assert_eq!(
            parse(&["keygen", "new.key"]).unwrap().paths,
            vec!["new.key"]
        );
        assert!(parse(&["pack", "a", "b", "--key-file"]).is_err());
        assert!(parse(&["pack", "a", "b", "--key-file", "--force"]).is_err());
        assert!(parse(&["pack", "a", "b", "--key-file", "x", "--key-file", "y"]).is_err());
        assert!(parse(&["keygen"]).is_err());
        assert!(parse(&["keygen", "a", "b"]).is_err());
        assert!(
            parse(&["keygen", "k", "--force"]).is_err(),
            "never overwrite a key"
        );
        assert!(parse(&["keygen", "k", "--base", "x"]).is_err());
    }

    #[test]
    fn signing_options_parse_and_are_checked() {
        let a = parse(&["pack", "a", "b", "--encrypt", "--sign-key", "s.key"]).unwrap();
        assert_eq!(a.sign_key.as_deref(), Some("s.key"));
        let u = parse(&["unpack", "a", "-", "--verify-key", "v.pub"]).unwrap();
        assert_eq!(u.verify_key.as_deref(), Some("v.pub"));
        assert!(parse(&["unpack", "a", "b", "--sign-key", "s.key"]).is_err());
        assert!(parse(&["pack", "a", "b", "--verify-key", "v.pub"]).is_err());
        assert!(parse(&["pack", "a", "b", "--sign-key"]).is_err());
        assert!(parse(&["pack", "a", "b", "--sign-key", "--force"]).is_err());
        assert!(parse(&["pack", "a", "b", "--sign-key", "x", "--sign-key", "y"]).is_err());
        assert!(parse(&["sign-keygen", "priv"]).is_err(), "needs two paths");
        assert!(parse(&["sign-keygen", "priv", "pub", "--force"]).is_err());
        assert!(parse(&["sign-keygen", "priv", "pub"]).is_ok());
        assert!(!parse(&["sign-keygen", "priv", "pub"]).unwrap().classic);
        assert!(
            parse(&["sign-keygen", "priv", "pub", "--classic"])
                .unwrap()
                .classic
        );
        assert!(parse(&["pack", "a", "b", "--classic"]).is_err());
        assert!(parse(&["keygen", "k", "--classic"]).is_err());
        let p = parse(&["sign-keygen", "priv", "pub", "--ml-dsa-87"]).unwrap();
        assert!(p.ml_dsa_87 && !p.classic);
        assert!(!parse(&["sign-keygen", "priv", "pub"]).unwrap().ml_dsa_87);
        assert!(parse(&["sign-keygen", "priv", "pub", "--ml-dsa-87", "--classic"]).is_err());
        assert!(parse(&["sign-keygen", "priv", "pub", "--ml-dsa-65"]).is_err());
        let p = parse(&["sign-keygen", "priv", "pub", "--pure-ml-dsa-87"]).unwrap();
        assert!(p.pure_ml_dsa_87 && !p.ml_dsa_87 && !p.classic);
        assert!(
            !parse(&["sign-keygen", "priv", "pub"])
                .unwrap()
                .pure_ml_dsa_87
        );
        for both in [
            &["--pure-ml-dsa-87", "--ml-dsa-87"][..],
            &["--pure-ml-dsa-87", "--classic"],
            &["--classic", "--ml-dsa-87", "--pure-ml-dsa-87"],
        ] {
            let mut argv = vec!["sign-keygen", "priv", "pub"];
            argv.extend_from_slice(both);
            let err = parse(&argv).err().unwrap();
            assert!(err.contains("choose one of"), "{both:?}: {err}");
        }
        assert!(parse(&["sign-keygen", "priv", "pub", "--pure-ml-dsa-65"]).is_err());
        for cmd in [
            &["pack", "a", "b", "--ml-dsa-87"][..],
            &["unpack", "a", "b", "--ml-dsa-87"],
            &["keygen", "k", "--ml-dsa-87"],
            &["convert", "a", "b", "--ml-dsa-87"],
            &["pack", "a", "b", "--pure-ml-dsa-87"],
            &["unpack", "a", "b", "--pure-ml-dsa-87"],
            &["keygen", "k", "--pure-ml-dsa-87"],
            &["convert", "a", "b", "--pure-ml-dsa-87"],
            &["manifest", "m", "a=b", "--pure-ml-dsa-87"],
        ] {
            assert!(parse(cmd).is_err(), "{cmd:?}");
        }
    }

    #[test]
    fn hash_options() {
        assert_eq!(parse(&["pack", "a", "b"]).unwrap().hash, None);
        for (name, suite) in [
            ("sha256", HashSuite::Sha256),
            ("sha384", HashSuite::Sha384),
            ("sha512", HashSuite::Sha512),
        ] {
            assert_eq!(
                parse(&["pack", "a", "b", "--hash", name]).unwrap().hash,
                Some(suite)
            );
            let p = parse(&["unpack", "a", "b", "--min-hash", name]).unwrap();
            assert_eq!(p.min_hash, Some(suite));
        }
        for bad in [
            &["pack", "a", "b", "--hash"][..],
            &["pack", "a", "b", "--hash", "sha1"],
            &["pack", "a", "b", "--hash", "SHA384"],
            &["pack", "a", "b", "--hash", "sha3-384"],
            &["pack", "a", "b", "--hash", "sha384", "--hash", "sha384"],
            &["unpack", "a", "b", "--hash", "sha384"],
            &["pack", "a", "b", "--min-hash", "sha384"],
            &["unpack", "a", "b", "--min-hash", "md5"],
            &[
                "unpack",
                "a",
                "b",
                "--min-hash",
                "sha384",
                "--min-hash",
                "sha512",
            ],
            &["keygen", "k", "--hash", "sha384"],
            &["convert", "a", "b", "--hash", "sha384"],
            &["sign-keygen", "a", "b", "--hash", "sha384"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sign_keygen_writes_a_matching_pair_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("strokepack-signkeys-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let private = dir.join("sign.key");
        let public = dir.join("sign.pub");
        let (pr, pu) = (private.to_str().unwrap(), public.to_str().unwrap());
        sign_keygen(pr, pu, Scheme::Hybrid).unwrap();
        let sk = SignKey::from_key_file(&fs::read(&private).unwrap()).unwrap();
        let vk = VerifyKey::from_key_file(&fs::read(&public).unwrap()).unwrap();
        assert_eq!((sk.scheme(), vk.scheme()), (Scheme::Hybrid, Scheme::Hybrid));
        assert!(
            vk.verify(b"m", &sk.sign(b"m").unwrap(), Scheme::Hybrid)
                .is_ok(),
            "pair matches"
        );
        let before = fs::read(&private).unwrap();
        assert!(
            sign_keygen(pr, pu, Scheme::Hybrid).is_err(),
            "refuses existing files"
        );
        let other = dir.join("other.pub");
        assert!(
            sign_keygen(pr, other.to_str().unwrap(), Scheme::Ed25519).is_err(),
            "refuses if either exists"
        );
        assert!(!other.exists(), "nothing written on refusal");
        assert_eq!(fs::read(&private).unwrap(), before, "private key untouched");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keygen_writes_a_valid_key_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("strokepack-keygen-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.key");
        let p = path.to_str().unwrap();
        keygen(p).unwrap();
        let first = fs::read(&path).unwrap();
        assert!(Key::from_key_file(&first).is_ok());
        assert!(keygen(p).is_err(), "must refuse an existing key file");
        assert_eq!(fs::read(&path).unwrap(), first, "existing key untouched");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_atomic_refuses_to_overwrite_without_force() {
        let dir = std::env::temp_dir().join(format!("strokepack-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.txt");
        let p = path.to_str().unwrap();
        let _ = fs::remove_file(&path);
        write_atomic(p, b"one", false).unwrap();
        assert!(matches!(
            write_atomic(p, b"two", false),
            Err(PackError::Io(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), b"one");
        write_atomic(p, b"two", true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        // no temp files left behind
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_limited_enforces_the_limit() {
        let dir = std::env::temp_dir().join(format!("strokepack-read-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("in.bin");
        fs::write(&path, [1u8; 10]).unwrap();
        let p = path.to_str().unwrap();
        assert_eq!(read_limited(p, 10).unwrap().len(), 10);
        assert!(matches!(read_limited(p, 9), Err(PackError::TooLarge(9))));
        assert!(matches!(
            read_limited("does/not/exist", 9),
            Err(PackError::Io(_))
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn packed_flag_and_convert_rules() {
        assert!(
            parse(&["pack", "a", "b", "--encrypt", "--packed"])
                .unwrap()
                .packed
        );
        assert!(parse(&["bench", "f", "--packed"]).unwrap().packed);
        let c = parse(&["convert", "a.spk", "b.spk", "--packed", "--force"]).unwrap();
        assert!(c.packed && c.force);
        assert!(!parse(&["convert", "a.spk", "b.spk"]).unwrap().packed);
        for bad in [
            vec!["unpack", "a", "b", "--packed"],
            vec!["keygen", "k", "--packed"],
            vec!["convert", "a"],
            vec!["convert", "a", "b", "c"],
            vec!["convert", "a", "b", "--encrypt"],
            vec!["convert", "a", "b", "--key-file", "k"],
            vec!["convert", "a", "b", "--no-compress"],
            vec!["convert", "a", "b", "--release", "2"],
            vec!["convert", "a", "b", "--base", "x"],
            vec!["convert", "a", "b", "--sign-key", "s"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn manifest_options_parse_and_are_checked() {
        let m = parse(&[
            "manifest",
            "m.spm",
            "sensor/a.env=a.spk",
            "b=b.spk",
            "--manifest-version",
            "3",
            "--expires-in",
            "3600",
            "--packed",
            "--sign-key",
            "s.key",
        ])
        .unwrap();
        assert_eq!((m.manifest_version, m.expires_in), (3, 3600));
        assert_eq!(m.paths.len(), 3);
        let base = ["manifest", "m", "a=a.spk"];
        let with = |extra: &[&str]| {
            let mut v = base.to_vec();
            v.extend_from_slice(&["--manifest-version", "1", "--expires-in", "60"]);
            v.extend_from_slice(extra);
            parse(&v)
        };
        assert!(with(&[]).is_ok());
        let max = manifest::MAX_LIFETIME_SECS.to_string();
        assert!(
            parse(&[
                "manifest",
                "m",
                "a=a",
                "--manifest-version",
                "1",
                "--expires-in",
                &max
            ])
            .is_ok()
        );
        let over = (manifest::MAX_LIFETIME_SECS + 1).to_string();
        for bad in [
            vec![
                "manifest",
                "m",
                "a=a",
                "--manifest-version",
                "1",
                "--expires-in",
                &over,
            ],
            vec!["manifest", "m", "a=a", "--expires-in", "60"], // no version
            vec!["manifest", "m", "a=a", "--manifest-version", "1"], // no expiry
            vec![
                "manifest",
                "m",
                "--manifest-version",
                "1",
                "--expires-in",
                "60",
            ], // no packs
            vec![
                "manifest",
                "m",
                "a.spk",
                "--manifest-version",
                "1",
                "--expires-in",
                "60",
            ],
            vec![
                "manifest",
                "m",
                "a=",
                "--manifest-version",
                "1",
                "--expires-in",
                "60",
            ],
            vec![
                "manifest",
                "m",
                "../a=a",
                "--manifest-version",
                "1",
                "--expires-in",
                "60",
            ],
            vec![
                "manifest",
                "m",
                "a=a",
                "--manifest-version",
                "0",
                "--expires-in",
                "60",
            ],
            vec!["pack", "a", "b", "--manifest-version", "1"],
            vec!["unpack", "a", "b", "--expires-in", "1"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
        for extra in [
            &["--encrypt"][..],
            &["--key-file", "k"],
            &["--no-compress"],
            &["--base", "x"],
            &["--classic"],
            &["--ml-dsa-87"],
            &["--pure-ml-dsa-87"],
            &["--verify-key", "v"],
            &["--manifest", "x"],
        ] {
            assert!(with(extra).is_err(), "{extra:?}");
        }
        let too_many: Vec<String> = (0..=manifest::MAX_ENTRIES)
            .map(|i| format!("p{i}=x"))
            .collect();
        let mut v = vec![
            "manifest",
            "m",
            "--manifest-version",
            "1",
            "--expires-in",
            "9",
        ];
        v.extend(too_many.iter().map(String::as_str));
        assert!(parse(&v).is_err(), "over MAX_ENTRIES");
    }

    #[test]
    fn unpack_manifest_options_parse_and_are_checked() {
        let u = parse(&[
            "unpack",
            "a.spk",
            "-",
            "--manifest",
            "m.spm",
            "--name",
            "sensor/a.env",
            "--min-manifest-version",
            "4",
            "--min-release",
            "2",
            "--state",
            "d.state",
        ])
        .unwrap();
        assert_eq!(u.manifest.as_deref(), Some("m.spm"));
        assert_eq!(u.name.as_deref(), Some("sensor/a.env"));
        assert_eq!((u.min_manifest_version, u.min_release), (4, 2));
        for bad in [
            vec!["unpack", "a", "-", "--manifest", "m"], // no name
            vec!["unpack", "a", "-", "--name", "n"],     // no manifest
            vec!["unpack", "a", "-", "--min-manifest-version", "1"],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "n",
                "--base",
                "b",
            ],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--manifest",
                "m2",
                "--name",
                "n",
            ],
            vec!["unpack", "a", "-", "--manifest", "--name", "n"],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "n",
                "--min-manifest-version",
                "0",
            ],
            vec!["pack", "a", "b", "--manifest", "m", "--name", "n"],
            vec!["convert", "a", "b", "--name", "n"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn merkle_flag_rules() {
        let m = parse(&[
            "manifest",
            "out",
            "a=a.spk",
            "--manifest-version",
            "1",
            "--expires-in",
            "60",
            "--merkle",
        ])
        .unwrap();
        assert!(m.merkle);
        for bad in [
            vec!["pack", "a", "b", "--merkle"],
            vec!["unpack", "a", "-", "--merkle"],
            vec!["convert", "a", "b", "--merkle"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn empty_arguments_are_refused() {
        for bad in [
            vec![""],
            vec!["pack", "", "out"],
            vec!["pack", "in", ""],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "",
                "--name",
                "n",
                "--state",
                "s",
            ],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "",
                "--state",
                "s",
            ],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "n",
                "--state",
                "",
            ],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "n",
                "--state",
                "s",
                "--trust",
                "",
            ],
            vec!["unpack", "a", "-", "--start-time", ""],
            vec!["trust", "", "v2.spt"],
            vec!["root", "out", ""],
            vec!["pack", "a", "b", "--key-file", ""],
            vec!["pack", "a", "b", "--release", ""],
        ] {
            let err = parse(&bad).err().unwrap_or_default();
            assert!(err.contains("empty argument"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn trust_root_rules() {
        let u = parse(&[
            "unpack",
            "a.spk",
            "-",
            "--manifest",
            "m",
            "--name",
            "n",
            "--state",
            "d",
            "--trust",
            "root.spt",
        ])
        .unwrap();
        assert_eq!(u.trust.as_deref(), Some("root.spt"));
        assert_eq!(
            parse(&["root", "out.spt", "spec.txt"]).unwrap().paths.len(),
            2
        );
        assert!(parse(&["root", "out.spt", "spec.txt", "--packed", "--force"]).is_ok());
        assert!(parse(&["root-sign", "in", "out", "--sign-key", "k"]).is_ok());
        assert_eq!(
            parse(&["trust", "dev.spt", "v2.spt", "v3.spt"])
                .unwrap()
                .paths
                .len(),
            3
        );
        let many: Vec<String> = (0..=MAX_TRUST_CHAIN + 1).map(|i| format!("r{i}")).collect();
        let mut too_long = vec!["trust"];
        too_long.extend(many.iter().map(String::as_str));
        for bad in [
            // --trust only with unpack --manifest, never with --verify-key
            vec!["unpack", "a", "-", "--trust", "r"],
            vec!["pack", "a", "b", "--trust", "r"],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "n",
                "--state",
                "d",
                "--trust",
                "r",
                "--verify-key",
                "v",
            ],
            vec![
                "unpack",
                "a",
                "-",
                "--manifest",
                "m",
                "--name",
                "n",
                "--state",
                "d",
                "--trust",
                "r",
                "--trust",
                "r2",
            ],
            // path counts
            vec!["root", "out.spt"],
            vec!["root-sign", "in"],
            vec!["trust", "dev.spt"],
            too_long,
            // options that make no sense for roots
            vec!["root", "o", "s", "--encrypt"],
            vec!["root", "o", "s", "--release", "2"],
            vec!["root-sign", "i", "o", "--key-file", "k"],
            vec!["trust", "dev.spt", "v2.spt", "--force"],
            vec!["trust", "dev.spt", "v2.spt", "--packed"],
            vec!["trust", "dev.spt", "v2.spt", "--sign-key", "k"],
            vec!["root", "o", "s", "--sign-key", "k"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn device_state_and_start_time_rules() {
        let base = ["unpack", "a.spk", "-", "--manifest", "m", "--name", "n"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            parse(&v)
        };
        let ok = with(&["--state", "d.state", "--start-time", "2026-12-12"]).unwrap();
        assert_eq!(ok.state.as_deref(), Some("d.state"));
        assert_eq!(ok.start_time, Some(1_797_033_600));
        assert_eq!(with(&["--state", "d"]).unwrap().start_time, None);
        for bad in [
            &[][..],                                         // the device must keep state
            &["--start-time", "2026-12-12"],                 // still no state
            &["--state"],                                    // no path
            &["--state", "--start-time"],                    // flag as path
            &["--state", "d", "--state", "e"],               // twice
            &["--state", "d", "--start-time", "2025-01-01"], // implausible
            &["--state", "d", "--start-time", "yesterday"],
            &[
                "--state",
                "d",
                "--start-time",
                "2026-12-12",
                "--start-time",
                "2026-12-13",
            ],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
        for bad in [
            vec!["unpack", "a", "-", "--state", "d"], // no manifest
            vec!["unpack", "a", "-", "--start-time", "2026-12-12"],
            vec!["pack", "a", "b", "--state", "d"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn decode_stroke_file_max_caps_manifests() {
        let dir = std::env::temp_dir().join(format!("strokepack-max-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let data = vec![7u8; 100];
        for (name, enc) in [
            ("t.spm", ByteStrokes.encode(&data)),
            ("p.spm", PackedStrokes.encode(&data)),
        ] {
            let path = dir.join(name);
            fs::write(&path, enc).unwrap();
            let p = path.to_str().unwrap();
            assert_eq!(decode_stroke_file_max(p, 100).unwrap(), data);
            assert!(decode_stroke_file_max(p, 99).is_err(), "{name}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn decode_stroke_file_reads_both_forms() {
        let dir = std::env::temp_dir().join(format!("strokepack-forms-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..70_000).map(|i| (i * 13 % 256) as u8).collect();
        let text = dir.join("t.spk");
        let packed = dir.join("p.spk");
        fs::write(&text, ByteStrokes.encode(&data)).unwrap();
        fs::write(&packed, PackedStrokes.encode(&data)).unwrap();
        let t = text.to_str().unwrap();
        let p = packed.to_str().unwrap();
        assert_eq!(decode_stroke_file(t).unwrap(), data);
        assert_eq!(decode_stroke_file(p).unwrap(), data);
        assert!(fs::metadata(&text).unwrap().len() > 5 * fs::metadata(&packed).unwrap().len());
        // A damaged packed file fails cleanly.
        let mut bad = PackedStrokes.encode(&data);
        let last = bad.len() - 1;
        bad[last] = 250;
        fs::write(&packed, &bad).unwrap();
        assert!(matches!(decode_stroke_file(p), Err(PackError::Format(_))));
        // Short files: empty text is an empty pack; a bare magic is an error.
        fs::write(&packed, b"").unwrap();
        assert!(decode_stroke_file(p).unwrap().is_empty());
        fs::write(&packed, b"STRK").unwrap();
        assert!(matches!(decode_stroke_file(p), Err(PackError::Format(_))));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn decode_stroke_file_streams_large_files() {
        let dir = std::env::temp_dir().join(format!("strokepack-stream-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.spk");
        // 300 KiB of bytes -> ~2 MiB of strokes, more than several 64 KiB chunks.
        let data: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
        fs::write(&path, ByteStrokes.encode(&data)).unwrap();
        assert_eq!(decode_stroke_file(path.to_str().unwrap()).unwrap(), data);
        fs::write(&path, b"||||x|").unwrap();
        assert!(matches!(
            decode_stroke_file(path.to_str().unwrap()),
            Err(PackError::Format(_))
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    const INSTALL: &[&str] = &[
        "slot-install",
        "in.spk",
        "--slots",
        "slots",
        "--manifest",
        "m.spm",
        "--name",
        "app",
        "--state",
        "dev.state",
        "--trust",
        "root.spr",
        "--key-file",
        "k",
    ];

    fn with(base: &[&str], extra: &[&str]) -> Vec<String> {
        base.iter().chain(extra).map(|s| s.to_string()).collect()
    }

    fn parse_vec(v: Vec<String>) -> Result<Args, String> {
        parse_args_from(v.into_iter())
    }

    #[test]
    fn slot_install_parses() {
        let a = parse(INSTALL).unwrap();
        assert_eq!(a.command, "slot-install");
        assert_eq!(a.slots.as_deref(), Some("slots"));
        assert_eq!(a.attempts, 0, "0 means the default");
        let a = parse_vec(with(INSTALL, &["--attempts", "10"])).unwrap();
        assert_eq!(a.attempts, slots::MAX_ATTEMPTS);
        let a = parse_vec(with(INSTALL, &["--attempts", "1"])).unwrap();
        assert_eq!(a.attempts, 1);
        // The other ways to name a signer, and the other unpack checks.
        let mut v = with(INSTALL, &["--min-hash", "sha384", "--min-release", "4"]);
        let i = v.iter().position(|s| s == "--trust").unwrap();
        v.splice(
            i..i + 2,
            ["--verify-key".to_string(), "pub.key".to_string()],
        );
        assert!(parse_vec(v).is_ok());
    }

    #[test]
    fn slot_attempts_are_bounded() {
        for bad in ["0", "11", "255", "256", "-1", "three", "1.5"] {
            assert!(
                parse_vec(with(INSTALL, &["--attempts", bad])).is_err(),
                "--attempts {bad}"
            );
        }
        assert!(parse_vec(with(INSTALL, &["--attempts"])).is_err());
        assert!(parse_vec(with(INSTALL, &["--attempts", "2", "--attempts", "3"])).is_err());
    }

    #[test]
    fn slot_install_needs_a_manifest_and_state() {
        let drop = |opt: &str| {
            let mut v = with(INSTALL, &[]);
            let i = v.iter().position(|s| s == opt).unwrap();
            v.drain(i..i + 2);
            parse_vec(v)
        };
        for opt in ["--slots", "--manifest", "--name", "--state"] {
            assert!(drop(opt).is_err(), "without {opt}");
        }
        // Neither --trust nor --verify-key: refused at run time (no signer).
        assert!(drop("--trust").is_ok());
        assert!(parse_vec(with(INSTALL, &["--verify-key", "pub.key"])).is_err());
    }

    #[test]
    fn slot_commands_refuse_pack_making_options() {
        for extra in [
            &["--encrypt"][..],
            &["--no-compress"],
            &["--packed"],
            &["--base", "full.spk"],
            &["--release", "3"],
            &["--sign-key", "s.key"],
            &["--hash", "sha384"],
            &["--merkle"],
            &["--classic"],
            &["--force"],
            &["--expires-in", "60"],
        ] {
            assert!(parse_vec(with(INSTALL, extra)).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn slot_command_shapes() {
        let ok = |v: &[&str]| parse(v).is_ok();
        assert!(ok(&["slot-start", "-", "--slots", "d", "--key-file", "k"]));
        assert!(ok(&["slot-start", "out", "--slots", "d", "--force"]));
        assert!(ok(&["slot-commit", "--slots", "d"]));
        assert!(ok(&["slot-abort", "--slots", "d"]));
        assert!(ok(&["slot-status", "--slots", "d"]));
        assert!(ok(&["slot-verify", "--slots", "d"]));
        assert!(!ok(&["slot-verify", "x", "--slots", "d"]));
        assert!(!ok(&["slot-verify", "--slots", "d", "--force"]));
        // Paths: one output for start, none for the others.
        assert!(!ok(&["slot-start", "--slots", "d"]));
        assert!(!ok(&["slot-start", "a", "b", "--slots", "d"]));
        assert!(!ok(&["slot-commit", "x", "--slots", "d"]));
        assert!(!ok(&["slot-status", "x", "--slots", "d"]));
        // --slots is required, given once, and not empty.
        assert!(!ok(&["slot-status"]));
        assert!(!ok(&["slot-status", "--slots"]));
        assert!(!ok(&["slot-status", "--slots", ""]));
        assert!(!ok(&["slot-status", "--slots", "d", "--slots", "e"]));
        // Options that belong to other slot commands.
        assert!(!ok(&["slot-start", "-", "--slots", "d", "--attempts", "2"]));
        assert!(!ok(&["slot-commit", "--slots", "d", "--force"]));
        assert!(!ok(&["slot-start", "-", "--slots", "d", "--manifest", "m"]));
        assert!(!ok(&["slot-commit", "--slots", "d", "--state", "s"]));
        assert!(!ok(&["slot-abort", "--slots", "d", "--trust", "r"]));
        assert!(!ok(&[
            "slot-status",
            "--slots",
            "d",
            "--min-hash",
            "sha512"
        ]));
        // --slots and --attempts belong to slot commands only.
        assert!(!ok(&["unpack", "a", "b", "--slots", "d"]));
        assert!(!ok(&["pack", "a", "b", "--attempts", "2"]));
        assert!(!ok(&["slot-reboot", "--slots", "d"]));
    }

    /// An absolute path on this platform (the helper itself need not exist
    /// for parsing).
    const HELPER: &str = if cfg!(windows) {
        "C:\\counter\\helper.cmd"
    } else {
        "/usr/libexec/counter-helper"
    };

    #[test]
    fn profile_option_rules() {
        let slot = |extra: &[&str]| {
            let mut v = vec!["slot-status", "--slots", "d"];
            v.extend_from_slice(extra);
            parse(&v)
        };
        let hw = ["--device-key-helper", HELPER, "--counter-helper", HELPER];
        // Each name parses; nothing else does, and only once.
        for (name, p) in [
            ("dev", profile::Profile::Dev),
            ("keyfile", profile::Profile::KeyFile),
            ("hardware", profile::Profile::Hardware),
        ] {
            let mut v = hw.to_vec();
            v.extend_from_slice(&["--profile", name]);
            assert_eq!(slot(&v).unwrap().profile, Some(p), "{name}");
        }
        for bad in [
            &["--profile"][..],
            &["--profile", "prod"],
            &["--profile", "Hardware"],
        ] {
            let mut v = hw.to_vec();
            v.extend_from_slice(bad);
            assert!(slot(&v).is_err(), "{bad:?}");
        }
        let mut twice = hw.to_vec();
        twice.extend_from_slice(&["--profile", "dev", "--profile", "hardware"]);
        assert!(slot(&twice).is_err());
        // hardware: both helpers.
        assert!(slot(&["--profile", "hardware", "--device-key-helper", HELPER]).is_err());
        assert!(
            slot(&[
                "--profile",
                "hardware",
                "--device-key",
                "k",
                "--counter-helper",
                HELPER
            ])
            .is_err()
        );
        // keyfile: any device key (checked at run time: it may come from the
        // environment) and the counter helper, never a counter file.
        assert!(
            slot(&[
                "--profile",
                "keyfile",
                "--device-key",
                "k",
                "--counter-helper",
                HELPER
            ])
            .is_ok()
        );
        assert!(slot(&["--profile", "keyfile", "--counter-helper", HELPER]).is_ok());
        assert!(slot(&["--profile", "keyfile", "--device-key", "k"]).is_err());
        for p in ["keyfile", "hardware"] {
            let e = slot(&["--profile", p, "--device-key", "k", "--counter", "c"])
                .err()
                .unwrap();
            assert!(e.contains("refuses --counter"), "{e}");
        }
        // dev: anything, a counter file included.
        assert!(slot(&["--profile", "dev", "--device-key", "k", "--counter", "c"]).is_ok());
        assert!(slot(&["--profile", "dev"]).is_ok());
        // Only where the device's files are read.
        assert!(parse(&["pack", "a", "b", "--profile", "dev"]).is_err());
        assert!(parse(&["unpack", "a", "b", "--profile", "dev"]).is_err());
        assert!(
            parse(&[
                "seal",
                "--state",
                "s",
                "--device-key",
                "k",
                "--profile",
                "dev"
            ])
            .is_ok()
        );
    }

    #[test]
    fn binding_options_parse_where_state_is_read() {
        let ok = |v: &[&str]| parse(v).is_ok();
        let key = ["--device-key", "dev.key"];
        // slot-* and unpack --manifest take a device key and a counter.
        let a = parse_vec(with(INSTALL, &key)).unwrap();
        assert_eq!(a.device_key.as_deref(), Some("dev.key"));
        let a = parse_vec(with(INSTALL, &["--device-key", "d", "--counter", "c"])).unwrap();
        assert_eq!(a.counter.as_deref(), Some("c"));
        let a = parse_vec(with(INSTALL, &["--counter-helper", HELPER])).unwrap();
        assert_eq!(a.counter_helper.as_deref(), Some(HELPER));
        assert!(ok(&["slot-status", "--slots", "d", "--device-key", "k"]));
        assert!(ok(&[
            "unpack",
            "a",
            "b",
            "--manifest",
            "m",
            "--name",
            "n",
            "--state",
            "s",
            "--device-key",
            "k",
            "--counter",
            "c"
        ]));
        // Elsewhere they would do nothing: refused.
        for cmd in [
            &["pack", "a", "b"][..],
            &["unpack", "a", "b"],
            &["keygen", "k"],
            &[
                "manifest",
                "m",
                "a=b",
                "--manifest-version",
                "1",
                "--expires-in",
                "60",
            ],
        ] {
            for extra in [&key[..], &["--counter", "c"], &["--counter-helper", HELPER]] {
                let v: Vec<&str> = cmd.iter().chain(extra).copied().collect();
                assert!(!ok(&v), "{v:?}");
            }
        }
        // Given once, with a value that is not a flag or empty.
        assert!(parse_vec(with(INSTALL, &["--device-key"])).is_err());
        assert!(parse_vec(with(INSTALL, &["--device-key", ""])).is_err());
        assert!(parse_vec(with(INSTALL, &["--device-key", "--counter"])).is_err());
        assert!(parse_vec(with(INSTALL, &["--device-key", "a", "--device-key", "b"])).is_err());
        assert!(parse_vec(with(INSTALL, &["--counter", "a", "--counter", "b"])).is_err());
        // One counter kind; a helper by absolute path only.
        assert!(
            parse_vec(with(
                INSTALL,
                &["--counter", "c", "--counter-helper", HELPER]
            ))
            .is_err()
        );
        for rel in ["helper.sh", "./helper.sh", "bin/helper"] {
            assert!(
                parse_vec(with(INSTALL, &["--counter-helper", rel])).is_err(),
                "{rel}"
            );
        }
    }

    #[test]
    fn seal_command_shapes() {
        let ok = |v: &[&str]| parse(v).is_ok();
        assert!(ok(&["seal", "--state", "s", "--device-key", "k"]));
        assert!(ok(&["seal", "--slots", "d", "--key-file", "p"]));
        assert!(ok(&[
            "seal",
            "--state",
            "s",
            "--slots",
            "d",
            "--key-file",
            "p",
            "--device-key",
            "k",
            "--counter",
            "c"
        ]));
        assert!(ok(&["seal", "--state", "s", "--counter-helper", HELPER]));
        // Something to seal, and no paths.
        assert!(!ok(&["seal", "--device-key", "k"]));
        assert!(!ok(&["seal", "x", "--state", "s"]));
        // Nothing that makes, verifies or writes a pack.
        for extra in [
            &["--force"][..],
            &["--encrypt"],
            &["--packed"],
            &["--release", "2"],
            &["--min-release", "2"],
            &["--verify-key", "v"],
            &["--trust", "r"],
            &["--manifest", "m", "--name", "n"],
            &["--start-time", "2026-12-12"],
            &["--attempts", "2"],
            &["--hash", "sha384"],
            &["--min-hash", "sha384"],
            &["--sign-key", "s"],
        ] {
            let v: Vec<&str> = ["seal", "--state", "s"]
                .iter()
                .chain(extra)
                .copied()
                .collect();
            assert!(!ok(&v), "{v:?}");
        }
        // --state still belongs to unpack --manifest, slot-install and seal.
        assert!(!ok(&["slot-commit", "--slots", "d", "--state", "s"]));
        assert!(!ok(&["unpack", "a", "b", "--state", "s"]));
    }
}
