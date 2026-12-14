//! End-to-end scenario: a device that stays offline for weeks and then
//! catches up, run against the real `strokepack` binary.
//!
//! While the device is away, the publisher ships two manifests, rotates the
//! trust root twice (root 2 adds a new role key, root 3 drops the old one), and
//! the device's own root expires. When the device comes back:
//!
//! 1. its expired root refuses every update until a newer root is installed;
//! 2. a chain with a gap (root 3 without root 2) and a root signed by fewer
//!    than the threshold of root keys are refused, and change nothing;
//! 3. the full chain is accepted even though root 2 expired meanwhile;
//! 4. a manifest that expired while it was away is refused;
//! 5. a manifest signed by the dropped role key is refused;
//! 6. the newest manifest installs;
//! 7. an older genuine manifest is then refused (rollback), and the device
//!    never moves back to an older root.
//!
//! Every refusal must leave the trusted root, the device state and the output
//! untouched (fail closed).
//!
//! Time: "weeks offline" is simulated with `--start-time`, which moves the
//! device's time forward (time only moves forward, so it can expire a manifest
//! but never revive one). Roots and manifests are built with the real clock.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400;

/// Exit codes (docs/exit-codes.md).
const ROLLBACK_REFUSED: i32 = 12;
const SIGNATURE_FAILED: i32 = 17;
const MANIFEST_EXPIRED: i32 = 18;

/// Secrets strokepack reads from the environment: never inherited by the test.
const SECRET_VARS: [&str; 4] = [
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
];

/// A scratch folder, removed when the test ends (pass or fail).
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after 1970")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("strokepack-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch folder");
        Scratch(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Cli<'a> {
    dir: &'a Path,
}

impl Cli<'_> {
    /// Runs strokepack in the scratch folder with a clean secret environment.
    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_strokepack"));
        cmd.args(args).current_dir(self.dir);
        for var in SECRET_VARS {
            cmd.env_remove(var);
        }
        cmd.output().expect("run strokepack")
    }

    /// Runs a step that must succeed.
    fn ok(&self, args: &[&str]) {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "strokepack {args:?} failed with {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Runs a step that must be refused with exit code `code`.
    fn refused(&self, args: &[&str], code: i32) {
        let out = self.run(args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "strokepack {args:?} should exit {code}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Runs a step that must be refused, whatever the exit code.
    fn refused_any(&self, args: &[&str]) {
        let out = self.run(args);
        assert!(
            !out.status.success(),
            "strokepack {args:?} should have been refused"
        );
    }
}

/// The device's files, snapshotted to prove a refusal changed nothing.
struct Device<'a> {
    s: &'a Scratch,
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    root: Vec<u8>,
    state: Option<Vec<u8>>,
    out: Option<Vec<u8>>,
}

impl Device<'_> {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            root: fs::read(self.s.path("device.spt")).expect("device root"),
            state: fs::read(self.s.path("device.state")).ok(),
            out: fs::read(self.s.path("app.env")).ok(),
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

fn root_spec(version: u32, expires_in: u64, role_keys: &str) -> String {
    format!(
        "version {version}\nexpires-in {expires_in}\nthreshold 2\n\
         root-key root-a.pub\nroot-key root-b.pub\nroot-key root-c.pub\n\
         role sensor keys {role_keys} prefixes sensor/\n"
    )
}

/// Builds `root-v<version>.spt`, signed by the given root keys.
fn make_root(
    cli: &Cli,
    s: &Scratch,
    version: u32,
    expires_in: u64,
    role_keys: &str,
    signers: &[&str],
) -> String {
    let spec = format!("root-v{version}.spec");
    let file = format!("root-v{version}.spt");
    fs::write(s.path(&spec), root_spec(version, expires_in, role_keys)).expect("write spec");
    cli.ok(&["root", &file, &spec]);
    for signer in signers {
        let key = format!("{signer}.sign");
        cli.ok(&["root-sign", &file, &file, "--sign-key", &key, "--force"]);
    }
    file
}

/// Packs release `release` and lists it in manifest `name`, signed by `signer`.
fn make_manifest(
    cli: &Cli,
    s: &Scratch,
    name: &str,
    release: u32,
    version: u32,
    expires_in: u64,
    signer: &str,
) {
    let src = format!("app-r{release}.env");
    let pack = format!("app-r{release}.spk");
    if !s.path(&pack).exists() {
        fs::write(s.path(&src), format!("RELEASE={release}\n")).expect("write source");
        cli.ok(&[
            "pack",
            &src,
            &pack,
            "--encrypt",
            "--release",
            &release.to_string(),
            "--key-file",
            "app.key",
        ]);
    }
    let entry = format!("sensor/app.env={pack}");
    let key = format!("{signer}.sign");
    cli.ok(&[
        "manifest",
        name,
        &entry,
        "--manifest-version",
        &version.to_string(),
        "--expires-in",
        &expires_in.to_string(),
        "--sign-key",
        &key,
    ]);
}

/// The device's install command for one manifest at device time `at`.
fn install<'a>(manifest: &'a str, pack: &'a str, at: &'a str) -> Vec<&'a str> {
    vec![
        "unpack",
        pack,
        "app.env",
        "--force",
        "--manifest",
        manifest,
        "--name",
        "sensor/app.env",
        "--state",
        "device.state",
        "--trust",
        "device.spt",
        "--key-file",
        "app.key",
        "--start-time",
        at,
    ]
}

#[test]
fn a_device_offline_for_weeks_catches_up_fail_closed() {
    let s = Scratch::new("offline");
    let cli = Cli { dir: &s.0 };
    let dev = Device { s: &s };

    // --- Keys: three root keys, the old and new sensor role keys, the app key.
    for k in ["root-a", "root-b", "root-c", "sensor-old", "sensor-new"] {
        cli.ok(&["sign-keygen", &format!("{k}.sign"), &format!("{k}.pub")]);
    }
    cli.ok(&["keygen", "app.key"]);

    // --- Provisioning: root 1 lasts two weeks; the old role key signs.
    let root1 = make_root(
        &cli,
        &s,
        1,
        14 * DAY,
        "sensor-old.pub",
        &["root-a", "root-b"],
    );
    fs::copy(s.path(&root1), s.path("device.spt")).expect("install first root");

    // Online: the device installs manifest 1, release 1.
    let t0 = now();
    let today = t0.to_string();
    make_manifest(&cli, &s, "m1.spm", 1, 1, 60 * DAY, "sensor-old");
    cli.ok(&install("m1.spm", "app-r1.spk", &today));
    assert_eq!(fs::read(s.path("app.env")).unwrap(), b"RELEASE=1\n");

    // --- The device goes offline. Meanwhile the publisher:
    // ships manifest 2, which expires after a week, signed with the new role
    // key (root 2 lists both role keys, root 3 only the new one, so this
    // manifest is refused for its expiry, not for its key);
    make_manifest(&cli, &s, "m2-short.spm", 2, 2, 7 * DAY, "sensor-new");
    // rotates to root 2 (both role keys) and root 3 (new role key only);
    let root2 = make_root(
        &cli,
        &s,
        2,
        14 * DAY,
        "sensor-old.pub sensor-new.pub",
        &["root-a", "root-b"],
    );
    let root3 = make_root(
        &cli,
        &s,
        3,
        365 * DAY,
        "sensor-new.pub",
        &["root-b", "root-c"],
    );
    // ships manifests 4 and 5 with the new role key.
    make_manifest(&cli, &s, "m4.spm", 4, 4, 60 * DAY, "sensor-new");
    make_manifest(&cli, &s, "m5.spm", 5, 5, 60 * DAY, "sensor-new");
    // An attacker holding the dropped role key signs a high version, and a
    // thief holding one root key signs a competing root 2.
    make_manifest(&cli, &s, "m9-revoked.spm", 9, 9, 60 * DAY, "sensor-old");
    // A manifest the dropped key signed that has also expired by the time
    // the device is back: the signature is checked before the expiry.
    make_manifest(&cli, &s, "m3-old-key.spm", 3, 3, 7 * DAY, "sensor-old");
    fs::write(
        s.path("thief-v2.spec"),
        root_spec(2, 365 * DAY, "sensor-old.pub"),
    )
    .unwrap();
    cli.ok(&["root", "thief-v2.spt", "thief-v2.spec"]);
    cli.ok(&[
        "root-sign",
        "thief-v2.spt",
        "thief-v2.spt",
        "--sign-key",
        "root-a.sign",
        "--force",
    ]);

    // --- Three weeks later the device reconnects.
    let back = (t0 + 21 * DAY).to_string();

    // 1. Its root expired while it was away: every update is refused, even
    //    one the old role key could have signed.
    let before = dev.snapshot();
    cli.refused(
        &install("m2-short.spm", "app-r2.spk", &back),
        MANIFEST_EXPIRED,
    );
    cli.refused(&install("m5.spm", "app-r5.spk", &back), MANIFEST_EXPIRED);
    assert_eq!(dev.snapshot(), before, "an expired root changes nothing");

    // 2. A chain with a gap, and a root without the threshold, are refused
    //    and leave the trusted root as it was.
    cli.refused_any(&["trust", "device.spt", &root3]);
    cli.refused_any(&["trust", "device.spt", "thief-v2.spt"]);
    cli.refused_any(&["trust", "device.spt", "thief-v2.spt", &root3]);
    assert_eq!(dev.snapshot(), before, "a refused chain changes nothing");

    // 3. The full chain is accepted, although root 2 has expired by now:
    //    `trust` checks the signatures, not the expiry.
    cli.ok(&["trust", "device.spt", &root2, &root3]);
    assert_eq!(
        fs::read(s.path("device.spt")).unwrap(),
        fs::read(s.path(&root3)).unwrap()
    );
    let caught_up = dev.snapshot();

    // 4. The manifest that expired while the device was away is refused.
    cli.refused(
        &install("m2-short.spm", "app-r2.spk", &back),
        MANIFEST_EXPIRED,
    );
    // 5. The dropped role key no longer signs for the device.
    cli.refused(
        &install("m9-revoked.spm", "app-r9.spk", &back),
        SIGNATURE_FAILED,
    );
    //    Signature first: a dropped-key manifest that has also expired is
    //    refused for its key (17), before its expiry (18) is read.
    cli.refused(
        &install("m3-old-key.spm", "app-r3.spk", &back),
        SIGNATURE_FAILED,
    );
    assert_eq!(
        dev.snapshot(),
        caught_up,
        "refused manifests change nothing"
    );

    // 6. The newest manifest installs, skipping the releases it missed.
    cli.ok(&install("m5.spm", "app-r5.spk", &back));
    assert_eq!(fs::read(s.path("app.env")).unwrap(), b"RELEASE=5\n");
    let installed = dev.snapshot();
    assert_ne!(installed.state, caught_up.state, "the state moved forward");

    // 7. Rollback: an older, genuine, unexpired manifest is now refused ...
    cli.refused(&install("m4.spm", "app-r4.spk", &back), ROLLBACK_REFUSED);
    // ... also when the device's clock falls back to the real time: the
    // stored time floor keeps the device's time where it was.
    cli.refused(&install("m4.spm", "app-r4.spk", &today), ROLLBACK_REFUSED);
    cli.refused(
        &install("m2-short.spm", "app-r2.spk", &today),
        MANIFEST_EXPIRED,
    );
    assert_eq!(
        dev.snapshot(),
        installed,
        "refused rollbacks change nothing"
    );

    // ... and the device never moves back to an older root: older roots are
    // skipped, the trusted root stays root 3.
    cli.ok(&["trust", "device.spt", &root1, &root2]);
    assert_eq!(
        fs::read(s.path("device.spt")).unwrap(),
        fs::read(s.path(&root3)).unwrap()
    );

    // The same manifest can be retried (a failed install is not stuck).
    cli.ok(&install("m5.spm", "app-r5.spk", &back));
    assert_eq!(fs::read(s.path("app.env")).unwrap(), b"RELEASE=5\n");
}

/// A root spec with its own root keys, for rotations that replace one.
fn root_spec_keys(version: u32, expires_in: u64, root_keys: &[&str], role_keys: &str) -> String {
    let keys: String = root_keys
        .iter()
        .map(|k| format!("root-key {k}.pub\n"))
        .collect();
    format!(
        "version {version}\nexpires-in {expires_in}\nthreshold 2\n{keys}\
         role sensor keys {role_keys} prefixes sensor/\n"
    )
}

fn make_root_keys(
    cli: &Cli,
    s: &Scratch,
    version: u32,
    expires_in: u64,
    root_keys: &[&str],
    signers: &[&str],
) -> String {
    let spec = format!("root-v{version}.spec");
    let file = format!("root-v{version}.spt");
    fs::write(
        s.path(&spec),
        root_spec_keys(version, expires_in, root_keys, "sensor-new.pub"),
    )
    .expect("write spec");
    cli.ok(&["root", &file, &spec]);
    for signer in signers {
        let key = format!("{signer}.sign");
        cli.ok(&["root-sign", &file, &file, "--sign-key", &key, "--force"]);
    }
    file
}

/// Six months offline. While the device is away the publisher ships a
/// manifest every month (each valid for 30 days), rotates the trust root
/// every two months (roots 2 and 3 valid for 45 days, root 4 for a year),
/// and root 4 retires root key A, which is then stolen. When the device
/// comes back after 180 days:
///
/// 1. its own root (30 days) expired months ago: every update is refused;
/// 2. a chain missing one rotation, a root signed by the thief with key A
///    alone, and the thief's root appended after the real chain are refused
///    and change nothing;
/// 3. the full chain of three rotations is accepted, although roots 2 and 3
///    expired long ago;
/// 4. every monthly manifest it missed has expired and is refused;
/// 5. the current manifest installs, skipping five releases;
/// 6. an older manifest that is still valid is refused as a rollback; with
///    the clock set back to the day it went offline, the stored time floor
///    keeps every expired manifest expired; older roots never replace root 4.
#[test]
fn a_device_offline_for_six_months_catches_up_fail_closed() {
    let s = Scratch::new("offline-6m");
    let cli = Cli { dir: &s.0 };
    let dev = Device { s: &s };
    for k in [
        "root-a",
        "root-b",
        "root-c",
        "root-d",
        "sensor-old",
        "sensor-new",
    ] {
        cli.ok(&["sign-keygen", &format!("{k}.sign"), &format!("{k}.pub")]);
    }
    cli.ok(&["keygen", "app.key"]);

    // Provisioning: root 1 (keys A, B, C) is valid for 30 days.
    let root1 = make_root(
        &cli,
        &s,
        1,
        30 * DAY,
        "sensor-old.pub sensor-new.pub",
        &["root-a", "root-b"],
    );
    fs::copy(s.path(&root1), s.path("device.spt")).expect("install first root");
    let t0 = now();
    let day0 = t0.to_string();
    make_manifest(&cli, &s, "m1.spm", 1, 1, 30 * DAY, "sensor-new");
    cli.ok(&install("m1.spm", "app-r1.spk", &day0));
    assert_eq!(fs::read(s.path("app.env")).unwrap(), b"RELEASE=1\n");

    // Offline for six months. Monthly manifests 2-6, each valid for 30
    // days from when it was made (here: now, so all expire before day 180).
    for r in 2..=6 {
        make_manifest(&cli, &s, &format!("m{r}.spm"), r, r, 30 * DAY, "sensor-new");
    }
    // Rotations: root 2 and 3 keep keys A, B, C (45 days each); root 4
    // retires A for D and lasts a year. Each is signed by two keys of the
    // root before it that it also lists.
    let abc = ["root-a", "root-b", "root-c"];
    let root2 = make_root_keys(&cli, &s, 2, 45 * DAY, &abc, &["root-a", "root-b"]);
    let root3 = make_root_keys(&cli, &s, 3, 45 * DAY, &abc, &["root-b", "root-c"]);
    let root4 = make_root_keys(
        &cli,
        &s,
        4,
        365 * DAY,
        &["root-b", "root-c", "root-d"],
        &["root-b", "root-c"],
    );
    // The current manifest, valid for a year, and an older one re-signed
    // for a year (genuine and unexpired, but older: a rollback).
    make_manifest(&cli, &s, "m7.spm", 7, 7, 365 * DAY, "sensor-new");
    make_manifest(&cli, &s, "m6-long.spm", 6, 6, 365 * DAY, "sensor-new");
    // The thief holds the retired key A only.
    fs::write(
        s.path("thief-v5.spec"),
        root_spec_keys(5, 365 * DAY, &["root-a", "root-d"], "sensor-old.pub"),
    )
    .unwrap();
    cli.ok(&["root", "thief-v5.spt", "thief-v5.spec"]);
    cli.ok(&[
        "root-sign",
        "thief-v5.spt",
        "thief-v5.spt",
        "--sign-key",
        "root-a.sign",
        "--force",
    ]);

    // Day 180: the device reconnects.
    let back = (t0 + 180 * DAY).to_string();

    // 1. Its root expired 150 days ago.
    let before = dev.snapshot();
    cli.refused(&install("m7.spm", "app-r7.spk", &back), MANIFEST_EXPIRED);
    assert_eq!(dev.snapshot(), before, "an expired root changes nothing");

    // 2. Broken or forged chains change nothing.
    cli.refused_any(&["trust", "device.spt", &root2, &root4]);
    cli.refused_any(&["trust", "device.spt", "thief-v5.spt"]);
    cli.refused_any(&[
        "trust",
        "device.spt",
        &root2,
        &root3,
        &root4,
        "thief-v5.spt",
    ]);
    assert_eq!(dev.snapshot(), before, "a refused chain changes nothing");

    // 3. The full chain is accepted although roots 2 and 3 expired.
    cli.ok(&["trust", "device.spt", &root2, &root3, &root4]);
    assert_eq!(
        fs::read(s.path("device.spt")).unwrap(),
        fs::read(s.path(&root4)).unwrap()
    );
    // The thief's root on top of root 4 is still refused (A was retired).
    cli.refused_any(&["trust", "device.spt", "thief-v5.spt"]);
    let caught_up = dev.snapshot();

    // 4. Every monthly manifest it missed has expired.
    for r in 2..=6 {
        cli.refused(
            &install(&format!("m{r}.spm"), &format!("app-r{r}.spk"), &back),
            MANIFEST_EXPIRED,
        );
    }
    assert_eq!(
        dev.snapshot(),
        caught_up,
        "expired manifests change nothing"
    );

    // 5. The current manifest installs, skipping releases 2-6.
    cli.ok(&install("m7.spm", "app-r7.spk", &back));
    assert_eq!(fs::read(s.path("app.env")).unwrap(), b"RELEASE=7\n");
    let installed = dev.snapshot();

    // 6. No way back. An older manifest that is still valid (version 6,
    //    re-signed for a year) is refused as a rollback, at day 180 and with
    //    the clock set back to day 0. With the clock back, the stored time
    //    floor keeps the device at day 180, so the expired monthly manifests
    //    stay expired: setting the clock back revives nothing.
    cli.refused(
        &install("m6-long.spm", "app-r6.spk", &back),
        ROLLBACK_REFUSED,
    );
    cli.refused(
        &install("m6-long.spm", "app-r6.spk", &day0),
        ROLLBACK_REFUSED,
    );
    cli.refused(&install("m6.spm", "app-r6.spk", &day0), MANIFEST_EXPIRED);
    cli.refused(&install("m1.spm", "app-r1.spk", &day0), MANIFEST_EXPIRED);
    assert_eq!(
        dev.snapshot(),
        installed,
        "refused rollbacks change nothing"
    );
    cli.ok(&["trust", "device.spt", &root1, &root2, &root3]);
    assert_eq!(
        fs::read(s.path("device.spt")).unwrap(),
        fs::read(s.path(&root4)).unwrap()
    );
}
