//! End-to-end scenario: binding profiles across a mixed fleet, run against
//! the real `strokepack` binary (see `profile` and `binding`).
//!
//! Real fleets are not uniform: some devices have a TPM, some don't, some
//! insist on SHA-512. One fleet, one pack key, one signing key, one release
//! stream; each device runs at its own profile and hash floor:
//!
//! | device | profile    | device key      | counter        | --min-hash |
//! |--------|------------|-----------------|----------------|------------|
//! | hw0    | `hardware` | hardware helper | counter helper | sha512     |
//! | hw1    | `hardware` | hardware helper | counter helper | (default)  |
//! | kf0    | `keyfile`  | key file        | counter helper | (default)  |
//! | dv0    | `dev`      | key file        | counter file   | (default)  |
//!
//! 1. Provisioning: `seal --profile <p>` on each; the files are created at
//!    that profile.
//! 2. Releases 1 and 2 (SHA-512) fleet-wide, every device on its own
//!    options and none passing `--profile` again: the profile comes from
//!    the device's files.
//! 3. Misconfigurations, each refused with `key_missing` and leaving the
//!    device exactly as it was: a hardware device run with a counter file,
//!    without its counter, or with a key file; a key-file device run with a
//!    counter file; a dev device under a `STROKEPACK_PROFILE` floor; a bad
//!    floor value. Option combinations no environment can fix are usage
//!    errors.
//! 4. Raising: the dev device is moved to `keyfile` with `seal` (counter
//!    file to counter helper), then refuses its old options. Lowering is
//!    refused: `seal --profile dev` on a hardware device leaves it at
//!    hardware.
//! 5. Mixed hashes: a SHA-384 release 3 is refused by the device that
//!    insists on SHA-512 and installed by the others; the publisher serves
//!    that device SHA-512 packs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: i32 = 2;
const KEY_MISSING: i32 = 11;

const SECRET_VARS: [&str; 6] = [
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
    "STROKEPACK_DEVICE_KEY",
    "STROKEPACK_PROFILE",
];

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

fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

struct Cli<'a> {
    dir: &'a Path,
}

impl Cli<'_> {
    /// Runs strokepack with no secret or profile variables, plus `env`.
    fn run_env(&self, args: &[String], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_strokepack"));
        cmd.args(args).current_dir(self.dir);
        for var in SECRET_VARS {
            cmd.env_remove(var);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run strokepack")
    }

    /// Must succeed; returns stdout and stderr.
    fn ok(&self, args: &[String]) -> (String, String) {
        let out = self.run_env(args, &[]);
        assert!(
            out.status.success(),
            "strokepack {args:?} failed with {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        (
            String::from_utf8(out.stdout).expect("UTF-8 output"),
            String::from_utf8(out.stderr).expect("UTF-8 log"),
        )
    }

    /// Must be refused with `code`; returns stderr.
    fn refused_env(&self, args: &[String], env: &[(&str, &str)], code: i32) -> String {
        let out = self.run_env(args, env);
        assert_eq!(
            out.status.code(),
            Some(code),
            "strokepack {args:?} {env:?} should exit {code}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn refused(&self, args: &[String], code: i32) -> String {
        self.refused_env(args, &[], code)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Key {
    Hardware,
    File,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Counter {
    Helper,
    File,
}

/// One device: its folder, how it binds, and its hash floor.
#[derive(Clone)]
struct Device {
    name: &'static str,
    key: Key,
    counter: Counter,
    min_hash: Option<&'static str>,
    /// Absolute paths of its helpers.
    key_helper: String,
    counter_helper: String,
}

impl Device {
    fn p(&self, f: &str) -> String {
        format!("{}/{f}", self.name)
    }

    /// The binding options this device runs with (no --profile).
    fn binding(&self) -> Vec<String> {
        let mut a = match self.key {
            Key::Hardware => strings(&["--device-key-helper", &self.key_helper]),
            Key::File => strings(&["--device-key", &self.p("device.key")]),
        };
        match self.counter {
            Counter::Helper => a.extend(strings(&["--counter-helper", &self.counter_helper])),
            Counter::File => a.extend(strings(&["--counter", &self.p("device.counter")])),
        }
        a
    }

    fn with(&self, mut a: Vec<String>, binding: Vec<String>) -> Vec<String> {
        a.extend(strings(&[
            "--slots",
            &self.p("slots"),
            "--key-file",
            "app.key",
        ]));
        a.extend(binding);
        a
    }

    fn seal(&self, profile: &str) -> Vec<String> {
        let a = strings(&[
            "seal",
            "--state",
            &self.p("device.state"),
            "--profile",
            profile,
        ]);
        self.with(a, self.binding())
    }

    fn install_with(&self, release: u64, binding: Vec<String>) -> Vec<String> {
        let mut a = strings(&[
            "slot-install",
            &format!("app{release}.spk"),
            "--manifest",
            &format!("m{release}.spm"),
            "--name",
            "app",
            "--state",
            &self.p("device.state"),
            "--verify-key",
            "pub.pub",
        ]);
        if let Some(h) = self.min_hash {
            a.extend(strings(&["--min-hash", h]));
        }
        self.with(a, binding)
    }

    fn install(&self, release: u64) -> Vec<String> {
        self.install_with(release, self.binding())
    }

    fn slot(&self, cmd: &str, extra: &[&str]) -> Vec<String> {
        let mut a = strings(&[cmd]);
        a.extend(strings(extra));
        self.with(a, self.binding())
    }

    /// Install, start and commit `release`; returns the install log.
    fn update(&self, cli: &Cli, release: u64) -> String {
        let (_, log) = cli.ok(&self.install(release));
        cli.ok(&self.slot("slot-start", &[&self.p("app.out"), "--force"]));
        assert_eq!(
            fs::read(cli.dir.join(self.p("app.out"))).unwrap(),
            app(release),
            "{}",
            self.name
        );
        cli.ok(&self.slot("slot-commit", &[]));
        let (status, _) = cli.ok(&self.slot("slot-status", &[]));
        assert!(status.contains(&format!("\"floor\":{release}")), "{status}");
        log
    }

    /// The device's files, byte for byte (counter stores included).
    fn snapshot(&self, s: &Scratch) -> Vec<(String, Vec<u8>)> {
        let mut out = vec![];
        walk(&s.path(self.name), &s.0, &mut out);
        out.sort();
        out
    }
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let p = e.expect("dir entry").path();
        if p.is_dir() {
            walk(&p, base, out);
        } else if p.file_name().is_some_and(|n| n != "slots.lock") {
            let name = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            out.push((name, fs::read(&p).expect("read device file")));
        }
    }
}

fn app(release: u64) -> Vec<u8> {
    format!(
        "release {release}\n{}\n",
        "z".repeat(120 * release as usize)
    )
    .into_bytes()
}

fn executable(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let _ = p;
}

/// A counter helper keeping its values in files next to it (the stand-in for
/// a TPM NV counter). Returns its absolute path.
fn write_counter_helper(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        let p = dir.join("counter.cmd");
        fs::write(
            &p,
            "@echo off\r\nsetlocal\r\nset \"f=%~dp0counter-%2.txt\"\r\nif not exist \"%f%\" (>\"%f%\" echo 0)\r\nset /p v=<\"%f%\"\r\nif not \"%1\"==\"advance\" goto out\r\nif %3 LEQ %v% goto out\r\n>\"%f%\" echo %3\r\nset v=%3\r\n:out\r\necho %v%\r\n",
        )
        .unwrap();
        p
    } else {
        let p = dir.join("counter.sh");
        fs::write(
            &p,
            "#!/bin/sh\nf=\"$(dirname \"$0\")/counter-$2.txt\"\n[ -f \"$f\" ] || echo 0 > \"$f\"\nv=$(cat \"$f\")\nif [ \"$1\" = advance ] && [ \"$3\" -gt \"$v\" ]; then echo \"$3\" > \"$f\"; v=$3; fi\necho \"$v\"\n",
        )
        .unwrap();
        executable(&p);
        p
    }
}

/// A hardware key helper holding `key` (the stand-in for a TPM HMAC key):
/// OpenSSL on Unix, .NET through PowerShell on Windows.
fn write_key_helper(dir: &Path, key: u8) -> PathBuf {
    if cfg!(windows) {
        let bytes = vec![format!("0x{key:02x}"); 32].join(",");
        fs::write(
            dir.join("key.ps1"),
            format!(
                "param([string]$op, [string]$purpose)\n\
                 if ($op -ne 'hmac-sha384') {{ exit 2 }}\n\
                 $ms = New-Object System.IO.MemoryStream\n\
                 [Console]::OpenStandardInput().CopyTo($ms)\n\
                 $h = New-Object System.Security.Cryptography.HMACSHA384 -ArgumentList (,[byte[]]({bytes}))\n\
                 $t = $h.ComputeHash($ms.ToArray())\n\
                 [Console]::Out.Write((($t | ForEach-Object {{ $_.ToString('x2') }}) -join '') + \"`n\")\n"
            ),
        )
        .unwrap();
        let p = dir.join("key.cmd");
        fs::write(
            &p,
            "@powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%~dp0key.ps1\" %*\r\n",
        )
        .unwrap();
        p
    } else {
        let p = dir.join("key.sh");
        let hex = format!("{key:02x}").repeat(32);
        fs::write(
            &p,
            format!(
                "#!/bin/sh\n[ \"$1\" = hmac-sha384 ] || exit 2\nopenssl dgst -sha384 -mac HMAC -macopt hexkey:{hex} -r | cut -d' ' -f1\n"
            ),
        )
        .unwrap();
        executable(&p);
        p
    }
}

fn publish(cli: &Cli, release: u64, hash: &str) {
    fs::write(cli.dir.join(format!("app{release}.bin")), app(release)).unwrap();
    cli.ok(&strings(&[
        "pack",
        &format!("app{release}.bin"),
        &format!("app{release}.spk"),
        "--encrypt",
        "--key-file",
        "app.key",
        "--release",
        &release.to_string(),
        "--hash",
        hash,
        "--force",
    ]));
    cli.ok(&strings(&[
        "manifest",
        &format!("m{release}.spm"),
        &format!("app=app{release}.spk"),
        "--manifest-version",
        &release.to_string(),
        "--expires-in",
        "3600",
        "--sign-key",
        "pub.sign",
        "--force",
    ]));
}

#[test]
fn profiles_across_a_mixed_fleet() {
    let s = Scratch::new("profiles");
    let cli = Cli { dir: &s.0 };
    cli.ok(&strings(&["keygen", "app.key"]));
    cli.ok(&strings(&["sign-keygen", "pub.sign", "pub.pub"]));
    for r in 1..=2 {
        publish(&cli, r, "sha512");
    }

    let spec: [(&str, Key, Counter, Option<&str>, &str); 4] = [
        (
            "hw0",
            Key::Hardware,
            Counter::Helper,
            Some("sha512"),
            "hardware",
        ),
        ("hw1", Key::Hardware, Counter::Helper, None, "hardware"),
        ("kf0", Key::File, Counter::Helper, None, "keyfile"),
        ("dv0", Key::File, Counter::File, None, "dev"),
    ];
    let mut fleet = vec![];
    for (i, (name, key, counter, min_hash, _)) in spec.iter().enumerate() {
        let dir = s.path(name);
        fs::create_dir_all(&dir).unwrap();
        if *key == Key::File {
            cli.ok(&strings(&["keygen", &format!("{name}/device.key")]));
        }
        fleet.push(Device {
            name,
            key: *key,
            counter: *counter,
            min_hash: *min_hash,
            key_helper: write_key_helper(&dir, 0x40 + i as u8)
                .to_string_lossy()
                .into_owned(),
            counter_helper: write_counter_helper(&dir).to_string_lossy().into_owned(),
        });
    }

    // 1. Provisioning at each device's profile.
    for (d, (.., profile)) in fleet.iter().zip(spec) {
        let (_, log) = cli.ok(&d.seal(profile));
        assert!(log.contains(&format!("\"profile\":\"{profile}\"")), "{log}");
        assert!(log.contains("\"state\":\"created\""), "{log}");
        assert!(log.contains("\"slots\":\"created\""), "{log}");
        // Sealed again at the same profile: nothing changes.
        let before = d.snapshot(&s);
        let (_, log) = cli.ok(&d.seal(profile));
        assert!(log.contains("\"state\":\"already sealed\""), "{log}");
        assert_eq!(d.snapshot(&s), before, "{}", d.name);
    }

    // 2. Releases 1 and 2, no --profile: each device's files carry it.
    for r in 1..=2 {
        for (d, (.., profile)) in fleet.iter().zip(spec) {
            let log = d.update(&cli, r);
            assert!(
                log.contains(&format!("\"profile\":\"{profile}\"")),
                "{}: {log}",
                d.name
            );
            assert!(log.contains("\"hash\":\"sha512\""), "{log}");
        }
    }

    // 3. Misconfigurations: refused, the device untouched.
    let (hw0, kf0, dv0) = (&fleet[0], &fleet[2], &fleet[3]);
    let refuse = |d: &Device, binding: Vec<String>, env: &[(&str, &str)], code: i32, says: &str| {
        let before = d.snapshot(&s);
        let log = cli.refused_env(&d.install_with(2, binding), env, code);
        assert!(log.contains(says), "{}: {log}", d.name);
        assert_eq!(d.snapshot(&s), before, "{} changed", d.name);
    };
    let hw_key = || strings(&["--device-key-helper", &hw0.key_helper]);
    let file_counter = |d: &Device| strings(&["--counter", &d.p("device.counter")]);
    // A hardware device with a counter file, without its counter, or with
    // a key file instead of its hardware key.
    refuse(
        hw0,
        [hw_key(), file_counter(hw0)].concat(),
        &[],
        KEY_MISSING,
        "sealed at profile hardware",
    );
    refuse(
        hw0,
        hw_key(),
        &[],
        KEY_MISSING,
        "sealed at profile hardware",
    );
    cli.ok(&strings(&["keygen", "hw0/stray.key"]));
    refuse(
        hw0,
        strings(&[
            "--device-key",
            "hw0/stray.key",
            "--counter-helper",
            &hw0.counter_helper,
        ]),
        &[],
        10, // auth_failed: the files are sealed to the hardware key
        "does not verify",
    );
    // A key-file device with a counter file.
    refuse(
        kf0,
        [
            strings(&["--device-key", &kf0.p("device.key")]),
            file_counter(kf0),
        ]
        .concat(),
        &[],
        KEY_MISSING,
        "sealed at profile keyfile",
    );
    // The device image's floor: a dev device can't run under it.
    refuse(
        dv0,
        dv0.binding(),
        &[("STROKEPACK_PROFILE", "keyfile")],
        KEY_MISSING,
        "declares profile keyfile",
    );
    refuse(
        dv0,
        dv0.binding(),
        &[("STROKEPACK_PROFILE", "Hardware")],
        KEY_MISSING,
        "STROKEPACK_PROFILE must be",
    );
    // ...and a hardware device under a hardware floor runs.
    let out = cli.run_env(
        &hw0.slot("slot-status", &[]),
        &[("STROKEPACK_PROFILE", "hardware")],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The env var is a floor: --profile dev doesn't lower it.
    let mut v = dv0.slot("slot-status", &[]);
    v.extend(strings(&["--profile", "dev"]));
    let log = cli.refused_env(&v, &[("STROKEPACK_PROFILE", "keyfile")], KEY_MISSING);
    assert!(log.contains("declares profile keyfile"), "{log}");
    // Combinations no environment can fix: usage errors.
    let mut v = kf0.slot("slot-status", &[]);
    v.extend(strings(&["--profile", "hardware"]));
    let log = cli.refused(&v, USAGE);
    assert!(
        log.contains("--device-key-helper and --counter-helper"),
        "{log}"
    );
    let mut v = dv0.slot("slot-status", &[]);
    v.extend(strings(&["--profile", "keyfile"]));
    let log = cli.refused(&v, USAGE);
    assert!(log.contains("refuses --counter"), "{log}");

    // 4. Raising dv0 to keyfile: from its counter file to a counter helper.
    let raised = Device {
        counter: Counter::Helper,
        ..dv0.clone()
    };
    let before = dv0.snapshot(&s);
    let (_, log) = cli.ok(&raised.seal("keyfile"));
    assert!(log.contains("\"profile\":\"keyfile\""), "{log}");
    assert!(log.contains("\"state\":\"profile raised\""), "{log}");
    assert!(log.contains("\"slots\":\"profile raised\""), "{log}");
    assert_ne!(dv0.snapshot(&s), before);
    // Its old options are refused now; the new ones run.
    refuse(
        dv0,
        dv0.binding(),
        &[],
        KEY_MISSING,
        "sealed at profile keyfile",
    );
    let log = raised.update(&cli, 2);
    assert!(log.contains("\"profile\":\"keyfile\""), "{log}");
    // Lowering: seal --profile dev on a hardware device keeps it at hardware.
    let before = hw0.snapshot(&s);
    let (_, log) = cli.ok(&hw0.seal("dev"));
    assert!(log.contains("\"profile\":\"hardware\""), "{log}");
    assert!(log.contains("\"state\":\"already sealed\""), "{log}");
    assert_eq!(hw0.snapshot(&s), before);

    // 5. Mixed hashes: release 3 in SHA-384.
    publish(&cli, 3, "sha384");
    let before = hw0.snapshot(&s);
    let out = cli.run_env(&hw0.install(3), &[]);
    assert!(!out.status.success(), "hw0 insists on SHA-512");
    assert_eq!(hw0.snapshot(&s), before);
    for d in [&fleet[1], &fleet[2], &raised] {
        let log = d.update(&cli, 3);
        assert!(log.contains("\"hash\":\"sha384\""), "{log}");
    }
    // The publisher serves hw0 its release 3 in SHA-512.
    publish(&cli, 3, "sha512");
    let log = hw0.update(&cli, 3);
    assert!(log.contains("\"hash\":\"sha512\""), "{log}");
}
