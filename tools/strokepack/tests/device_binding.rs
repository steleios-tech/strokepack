//! End-to-end scenario: device binding across a fleet, run against the real
//! `strokepack` binary (see `binding`).
//!
//! Six devices share the fleet's pack key and signing key. Each has its own
//! device key and monotonic counter:
//!
//! * devices 0-3 use a counter file, device 4 a counter helper (the stand-in
//!   for a TPM, RPMB or secure element), device 5 starts as a legacy,
//!   unbound device and is converted with `seal`.
//!
//! 1. Provisioning: `seal` on every device, release 1 installed, started and
//!    committed fleet-wide; every counter matches its file's generation.
//! 2. Release 2 fleet-wide.
//! 3. Refused, each leaving the device exactly as it was: an older copy of a
//!    device's own files, another device's files, a deleted counter, a
//!    deleted state file, a run without the device key, a sealed device's
//!    old unbound backup, a lying counter helper.
//! 4. Bad options: a counter without a device key, the pack key as device
//!    key, both counter kinds, a relative helper path.
//! 5. The documented limit: with a device key but no counter, an older copy
//!    of the device's own files is still accepted.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: i32 = 2;
const AUTH_FAILED: i32 = 10;
const KEY_MISSING: i32 = 11;
const ROLLBACK_REFUSED: i32 = 12;

const SECRET_VARS: [&str; 5] = [
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
    "STROKEPACK_DEVICE_KEY",
];

const FLEET: usize = 6;
const HELPER_DEVICE: usize = 4;
const LEGACY_DEVICE: usize = 5;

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
    fn run(&self, args: &[String]) -> Output {
        self.run_env(args, &[])
    }

    /// Runs strokepack with a clean secret environment plus `env`.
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

    fn ok(&self, args: &[String]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "strokepack {args:?} failed with {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("UTF-8 output")
    }

    /// Must be refused with `code`; returns stderr.
    fn refused(&self, args: &[String], code: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "strokepack {args:?} should exit {code}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// One device of the fleet: its folder and its binding options.
struct Device {
    n: usize,
    /// Counter file, helper, or none (legacy until sealed).
    counter: Counter,
    bound: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Counter {
    File,
    Helper,
}

impl Device {
    fn p(&self, f: &str) -> String {
        format!("dev{}/{f}", self.n)
    }

    /// --device-key and the counter, when the device is bound.
    fn binding(&self, s: &Scratch) -> Vec<String> {
        if !self.bound {
            return vec![];
        }
        let mut a = strings(&["--device-key", &self.p("device.key")]);
        match self.counter {
            Counter::File => a.extend(strings(&["--counter", &self.p("device.counter")])),
            Counter::Helper => a.extend(strings(&[
                "--counter-helper",
                helper_path(s, self.n).to_str().unwrap(),
            ])),
        }
        a
    }

    fn slot(&self, s: &Scratch, cmd: &str, extra: &[&str]) -> Vec<String> {
        let mut a = strings(&[cmd]);
        a.extend(strings(extra));
        a.extend(strings(&[
            "--slots",
            &self.p("slots"),
            "--key-file",
            "app.key",
        ]));
        a.extend(self.binding(s));
        a
    }

    fn install(&self, s: &Scratch, release: u64) -> Vec<String> {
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
            "--slots",
            &self.p("slots"),
            "--key-file",
            "app.key",
        ]);
        a.extend(self.binding(s));
        a
    }

    fn seal(&self, s: &Scratch) -> Vec<String> {
        let mut a = strings(&[
            "seal",
            "--state",
            &self.p("device.state"),
            "--slots",
            &self.p("slots"),
            "--key-file",
            "app.key",
        ]);
        a.extend(self.binding(s));
        a
    }

    /// Install, start and commit `release`.
    fn update(&self, cli: &Cli, s: &Scratch, release: u64) {
        cli.ok(&self.install(s, release));
        cli.ok(&self.slot(s, "slot-start", &[&self.p("app.out"), "--force"]));
        assert_eq!(fs::read(s.path(&self.p("app.out"))).unwrap(), app(release));
        cli.ok(&self.slot(s, "slot-commit", &[]));
        let status = cli.ok(&self.slot(s, "slot-status", &[]));
        assert!(status.contains(&format!("\"floor\":{release}")), "{status}");
    }

    /// The device's files, byte for byte (the counter and helper store too).
    fn snapshot(&self, s: &Scratch) -> Vec<(String, Vec<u8>)> {
        let mut out = vec![];
        walk(&s.path(&format!("dev{}", self.n)), &s.0, &mut out);
        out.sort();
        out
    }

    /// Generations: (slot record, state file), from slot-status and the
    /// sealed state file's header.
    fn generations(&self, cli: &Cli, s: &Scratch) -> (u64, u64) {
        let status = cli.ok(&self.slot(s, "slot-status", &[]));
        let g = status
            .split("\"generation\":")
            .nth(1)
            .and_then(|t| t.split(',').next())
            .and_then(|t| t.parse().ok())
            .expect("generation in status");
        let st = fs::read(s.path(&self.p("device.state"))).unwrap();
        assert_eq!(st[3], 3, "state file is sealed (format 3)");
        (g, u64::from_be_bytes(st[4..12].try_into().unwrap()))
    }

    /// The counter values: (slots, state).
    fn counters(&self, s: &Scratch) -> (u64, u64) {
        match self.counter {
            Counter::File => {
                let b = fs::read(s.path(&self.p("device.counter"))).unwrap();
                assert_eq!(&b[..4], b"SPC\x01");
                (
                    u64::from_be_bytes(b[4..12].try_into().unwrap()),
                    u64::from_be_bytes(b[12..20].try_into().unwrap()),
                )
            }
            Counter::Helper => {
                let read = |w: &str| -> u64 {
                    fs::read_to_string(s.path(&self.p(&format!("helper-{w}.txt"))))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap()
                };
                (read("slots"), read("state"))
            }
        }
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
        } else if p.file_name().is_some_and(|n| n == "slots.lock") {
            assert_eq!(fs::metadata(&p).expect("lock file").len(), 0);
        } else {
            let name = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            out.push((name, fs::read(&p).expect("read device file")));
        }
    }
}

/// Copies the device's state file and slots folder (not its key, counter
/// or helper store) into `to`.
fn copy_update_files(s: &Scratch, from: usize, to: &Path) {
    fs::create_dir_all(to.join("slots")).unwrap();
    let src = s.path(&format!("dev{from}"));
    fs::copy(src.join("device.state"), to.join("device.state")).unwrap();
    for f in ["slots.record", "a/pack.bin", "b/pack.bin"] {
        let from = src.join("slots").join(f);
        if from.exists() {
            let dst = to.join("slots").join(f);
            fs::create_dir_all(dst.parent().unwrap()).unwrap();
            fs::copy(from, dst).unwrap();
        }
    }
}

fn app(release: u64) -> Vec<u8> {
    format!(
        "release {release}\n{}\n",
        "y".repeat(150 * release as usize)
    )
    .into_bytes()
}

fn helper_path(s: &Scratch, n: usize) -> PathBuf {
    if cfg!(windows) {
        s.path(&format!("dev{n}/counter.cmd"))
    } else {
        s.path(&format!("dev{n}/counter.sh"))
    }
}

/// A counter helper keeping its values in files next to it. `lie` makes it
/// never raise the counter (a broken or hostile helper).
fn write_helper(s: &Scratch, n: usize, lie: bool) {
    let p = helper_path(s, n);
    if cfg!(windows) {
        let advance = if lie {
            ""
        } else {
            "if %3 LEQ %v% goto out\r\n>\"%f%\" echo %3\r\nset v=%3\r\n"
        };
        let body = format!(
            "@echo off\r\nsetlocal\r\nset \"f=%~dp0helper-%2.txt\"\r\nif not exist \"%f%\" (>\"%f%\" echo 0)\r\nset /p v=<\"%f%\"\r\nif not \"%1\"==\"advance\" goto out\r\n{advance}:out\r\necho %v%\r\n"
        );
        fs::write(&p, body).unwrap();
    } else {
        let advance = if lie {
            ""
        } else {
            "if [ \"$1\" = advance ] && [ \"$3\" -gt \"$v\" ]; then echo \"$3\" > \"$f\"; v=$3; fi\n"
        };
        let body = format!(
            "#!/bin/sh\nf=\"$(dirname \"$0\")/helper-$2.txt\"\n[ -f \"$f\" ] || echo 0 > \"$f\"\nv=$(cat \"$f\")\n{advance}echo \"$v\"\n"
        );
        fs::write(&p, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

#[test]
fn device_binding_across_a_fleet() {
    let s = Scratch::new("binding");
    let cli = Cli { dir: &s.0 };

    // Build side: fleet pack key, signing key, releases 1-3 and manifests.
    cli.ok(&strings(&["keygen", "app.key"]));
    cli.ok(&strings(&["sign-keygen", "pub.sign", "pub.pub"]));
    for r in 1..=3u64 {
        fs::write(s.path(&format!("app{r}.bin")), app(r)).unwrap();
        cli.ok(&strings(&[
            "pack",
            &format!("app{r}.bin"),
            &format!("app{r}.spk"),
            "--encrypt",
            "--key-file",
            "app.key",
            "--release",
            &r.to_string(),
        ]));
        cli.ok(&strings(&[
            "manifest",
            &format!("m{r}.spm"),
            &format!("app=app{r}.spk"),
            "--manifest-version",
            &r.to_string(),
            "--expires-in",
            "3600",
            "--sign-key",
            "pub.sign",
        ]));
    }

    // 1. Provisioning.
    let mut fleet: Vec<Device> = (0..FLEET)
        .map(|n| Device {
            n,
            counter: if n == HELPER_DEVICE {
                Counter::Helper
            } else {
                Counter::File
            },
            bound: n != LEGACY_DEVICE,
        })
        .collect();
    for d in &fleet {
        fs::create_dir_all(s.path(&format!("dev{}", d.n))).unwrap();
        cli.ok(&strings(&["keygen", &d.p("device.key")]));
        if d.counter == Counter::Helper {
            write_helper(&s, d.n, false);
        }
    }
    // Device keys are distinct (keygen draws each from the OS).
    let keys: std::collections::BTreeSet<Vec<u8>> = fleet
        .iter()
        .map(|d| fs::read(s.path(&d.p("device.key"))).unwrap())
        .collect();
    assert_eq!(keys.len(), FLEET);

    // The legacy device runs release 1 unbound first.
    fleet[LEGACY_DEVICE].update(&cli, &s, 1);
    let legacy_unbound_backup = fleet[LEGACY_DEVICE].snapshot(&s);

    for d in fleet.iter_mut() {
        d.bound = true;
        let log = String::from_utf8(cli.run(&d.seal(&s)).stderr).unwrap();
        assert!(log.contains("\"msg\":\"device sealed\""), "{log}");
        if d.n == LEGACY_DEVICE {
            assert!(log.contains("\"state\":\"sealed\""), "{log}");
            assert!(log.contains("\"slots\":\"sealed\""), "{log}");
        } else {
            assert!(log.contains("\"state\":\"created\""), "{log}");
        }
        // Sealing twice changes nothing.
        let before = d.snapshot(&s);
        let log = String::from_utf8(cli.run(&d.seal(&s)).stderr).unwrap();
        assert!(log.contains("already sealed"), "{log}");
        assert_eq!(d.snapshot(&s), before, "a second seal changed dev{}", d.n);
    }
    for d in &fleet {
        if d.n != LEGACY_DEVICE {
            d.update(&cli, &s, 1);
        }
        assert_eq!(d.generations(&cli, &s), d.counters(&s), "dev{}", d.n);
    }

    // The sealed legacy device refuses its own unbound backup, with a hint.
    {
        let d = &fleet[LEGACY_DEVICE];
        let sealed = d.snapshot(&s);
        for (name, bytes) in &legacy_unbound_backup {
            fs::write(s.path(name), bytes).unwrap();
        }
        let err = cli.refused(&d.slot(&s, "slot-status", &[]), AUTH_FAILED);
        assert!(err.contains("strokepack seal"), "{err}");
        let err = cli.refused(&d.install(&s, 2), AUTH_FAILED);
        assert!(err.contains("seal"), "{err}");
        for (name, bytes) in &sealed {
            fs::write(s.path(name), bytes).unwrap();
        }
    }

    // Keep device 0's files after release 1, to copy back later.
    let dev0_release1 = s.path("dev0-release1");
    copy_update_files(&s, 0, &dev0_release1);

    // 2. Release 2 fleet-wide.
    for d in &fleet {
        d.update(&cli, &s, 2);
        let (g, st) = d.generations(&cli, &s);
        assert_eq!((g, st), d.counters(&s), "dev{}", d.n);
    }

    // 3. Attacks. Each one must leave the device exactly as it was.
    let refused_unchanged = |d: &Device, args: Vec<String>, code: i32| -> String {
        let before = d.snapshot(&s);
        let err = cli.refused(&args, code);
        assert_eq!(d.snapshot(&s), before, "a refusal changed dev{}", d.n);
        err
    };

    // a) An older copy of device 0's own files: genuine, sealed with its own
    //    key, but below the counter.
    let d0 = &fleet[0];
    let current = s.path("dev0-current");
    copy_update_files(&s, 0, &current);
    copy_update_files_into(&dev0_release1, &s.path("dev0"));
    let err = refused_unchanged(d0, d0.slot(&s, "slot-status", &[]), ROLLBACK_REFUSED);
    assert!(err.contains("below the counter"), "{err}");
    refused_unchanged(
        d0,
        d0.slot(&s, "slot-start", &[&d0.p("app.out")]),
        ROLLBACK_REFUSED,
    );
    refused_unchanged(d0, d0.install(&s, 3), ROLLBACK_REFUSED);
    copy_update_files_into(&current, &s.path("dev0"));
    cli.ok(&d0.slot(&s, "slot-verify", &[]));

    // b) Device 1's files on device 2: same fleet key, other device key.
    let d2 = &fleet[2];
    let dev2_own = s.path("dev2-own");
    copy_update_files(&s, 2, &dev2_own);
    copy_update_files_into(&s.path("dev1"), &s.path("dev2"));
    refused_unchanged(d2, d2.slot(&s, "slot-status", &[]), AUTH_FAILED);
    refused_unchanged(d2, d2.install(&s, 3), AUTH_FAILED);
    copy_update_files_into(&dev2_own, &s.path("dev2"));
    cli.ok(&d2.slot(&s, "slot-verify", &[]));

    // c) A deleted counter file, then a deleted state file.
    let d3 = &fleet[3];
    let counter = s.path(&d3.p("device.counter"));
    let saved = fs::read(&counter).unwrap();
    fs::remove_file(&counter).unwrap();
    let err = refused_unchanged(d3, d3.slot(&s, "slot-status", &[]), ROLLBACK_REFUSED);
    assert!(err.contains("counter file is missing"), "{err}");
    fs::write(&counter, &saved).unwrap();
    let state = s.path(&d3.p("device.state"));
    let saved = fs::read(&state).unwrap();
    fs::remove_file(&state).unwrap();
    refused_unchanged(d3, d3.install(&s, 3), ROLLBACK_REFUSED);
    fs::write(&state, &saved).unwrap();

    // d) A bound device run without its device key: nothing is read as plain.
    let d1 = &fleet[1];
    let unbound = Device {
        n: 1,
        counter: Counter::File,
        bound: false,
    };
    refused_unchanged(d1, unbound.slot(&s, "slot-status", &[]), AUTH_FAILED);
    let err = refused_unchanged(d1, unbound.install(&s, 3), AUTH_FAILED);
    assert!(err.contains("does not verify"), "{err}");
    // unpack --manifest reads only the state file: refused as sealed.
    let unpack = |d: &Device, bind: bool| -> Vec<String> {
        let mut a = strings(&[
            "unpack",
            "app3.spk",
            &d.p("unpacked.out"),
            "--manifest",
            "m3.spm",
            "--name",
            "app",
            "--state",
            &d.p("device.state"),
            "--verify-key",
            "pub.pub",
            "--key-file",
            "app.key",
        ]);
        if bind {
            a.extend(d.binding(&s));
        }
        a
    };
    let err = refused_unchanged(d1, unpack(d1, false), AUTH_FAILED);
    assert!(err.contains("sealed to a device key"), "{err}");
    // With its binding, unpack --manifest works and keeps the counter in step.
    let d3 = &fleet[3];
    cli.ok(&unpack(d3, true));
    assert_eq!(fs::read(s.path(&d3.p("unpacked.out"))).unwrap(), app(3));
    assert_eq!(d3.generations(&cli, &s), d3.counters(&s));

    // e) Device 4's helper: an older copy is refused; a helper that does not
    //    raise the counter fails the update closed.
    let d4 = &fleet[HELPER_DEVICE];
    let dev4_r2 = s.path("dev4-release2");
    copy_update_files(&s, HELPER_DEVICE, &dev4_r2);
    d4.update(&cli, &s, 3);
    assert_eq!(d4.generations(&cli, &s), d4.counters(&s));
    let dev4_r3 = s.path("dev4-release3");
    copy_update_files(&s, HELPER_DEVICE, &dev4_r3);
    copy_update_files_into(&dev4_r2, &s.path("dev4"));
    refused_unchanged(d4, d4.slot(&s, "slot-status", &[]), ROLLBACK_REFUSED);
    copy_update_files_into(&dev4_r3, &s.path("dev4"));
    cli.ok(&d4.slot(&s, "slot-verify", &[]));
    write_helper(&s, HELPER_DEVICE, true);
    let err = cli.refused(&d4.install(&s, 3), ROLLBACK_REFUSED);
    assert!(err.contains("counter helper left state"), "{err}");
    // The state file went one generation ahead of the counter (as after a
    // power cut between the two writes): accepted once the helper works.
    write_helper(&s, HELPER_DEVICE, false);
    cli.ok(&d4.slot(&s, "slot-verify", &[]));
    let (_, state_gen) = d4.generations(&cli, &s);
    assert_eq!(d4.counters(&s).1 + 1, state_gen);
    d4.update(&cli, &s, 3);
    assert_eq!(d4.generations(&cli, &s), d4.counters(&s));

    // f) Bad options.
    let d0 = &fleet[0];
    let mut a = strings(&[
        "slot-status",
        "--slots",
        "dev0/slots",
        "--key-file",
        "app.key",
    ]);
    a.extend(strings(&["--counter", "dev0/device.counter"]));
    let err = cli.refused(&a, KEY_MISSING);
    assert!(err.contains("need a device key"), "{err}");
    let mut a = strings(&[
        "slot-status",
        "--slots",
        "dev0/slots",
        "--key-file",
        "app.key",
    ]);
    a.extend(strings(&["--device-key", "app.key"]));
    let err = cli.refused(&a, KEY_MISSING);
    assert!(err.contains("must not be the pack key"), "{err}");
    let mut a = d0.slot(&s, "slot-status", &[]);
    a.extend(strings(&[
        "--counter-helper",
        helper_path(&s, 4).to_str().unwrap(),
    ]));
    cli.refused(&a, USAGE);
    let mut a = strings(&[
        "slot-status",
        "--slots",
        "dev0/slots",
        "--key-file",
        "app.key",
    ]);
    a.extend(strings(&[
        "--device-key",
        "dev0/device.key",
        "--counter-helper",
        "counter.sh",
    ]));
    cli.refused(&a, USAGE);
    cli.refused(
        &strings(&["seal", "--device-key", "dev0/device.key"]),
        USAGE,
    );
    cli.refused(
        &strings(&[
            "pack",
            "app1.bin",
            "x.spk",
            "--device-key",
            "dev0/device.key",
        ]),
        USAGE,
    );
    cli.refused(
        &strings(&[
            "seal",
            "--state",
            "dev0/device.state",
            "--key-file",
            "app.key",
        ]),
        KEY_MISSING,
    );

    // 5. The documented limit: device key without a counter.
    let d0 = &fleet[0];
    let keyed_only = |cmd: &str| -> Vec<String> {
        strings(&[
            cmd,
            "--slots",
            "dev0/slots",
            "--key-file",
            "app.key",
            "--device-key",
            "dev0/device.key",
        ])
    };
    copy_update_files_into(&dev0_release1, &s.path("dev0"));
    let status = cli.ok(&keyed_only("slot-status"));
    assert!(
        status.contains("\"floor\":1"),
        "older copy accepted: {status}"
    );
    copy_update_files_into(&current, &s.path("dev0"));
    let status = cli.ok(&d0.slot(&s, "slot-status", &[]));
    assert!(status.contains("\"floor\":2"), "{status}");
}

/// Restores update files saved by `copy_update_files` into a device folder.
fn copy_update_files_into(from: &Path, device: &Path) {
    fs::copy(from.join("device.state"), device.join("device.state")).unwrap();
    for f in ["slots.record", "a/pack.bin", "b/pack.bin"] {
        let src = from.join("slots").join(f);
        let dst = device.join("slots").join(f);
        if src.exists() {
            fs::create_dir_all(dst.parent().unwrap()).unwrap();
            fs::copy(src, dst).unwrap();
        } else {
            let _ = fs::remove_file(dst);
        }
    }
}

/// A stand-in for a hardware key at `dir/<name>`: a helper that holds `key`
/// and prints the HMAC-SHA-384 of its stdin (OpenSSL on Unix, .NET through
/// PowerShell on Windows). Returns its absolute path.
fn write_hw_helper(dir: &Path, name: &str, key: u8) -> PathBuf {
    let hex = format!("{key:02x}").repeat(32);
    if cfg!(windows) {
        let bytes = vec![format!("0x{key:02x}"); 32].join(",");
        let ps1 = format!(
            "param([string]$op, [string]$purpose)\n\
             if ($op -ne 'hmac-sha384') {{ exit 2 }}\n\
             if (@('slots','state','counter') -notcontains $purpose) {{ exit 2 }}\n\
             $ms = New-Object System.IO.MemoryStream\n\
             [Console]::OpenStandardInput().CopyTo($ms)\n\
             $h = New-Object System.Security.Cryptography.HMACSHA384 -ArgumentList (,[byte[]]({bytes}))\n\
             $t = $h.ComputeHash($ms.ToArray())\n\
             [Console]::Out.Write((($t | ForEach-Object {{ $_.ToString('x2') }}) -join '') + \"`n\")\n"
        );
        fs::write(dir.join(format!("{name}.ps1")), ps1).unwrap();
        let p = dir.join(format!("{name}.cmd"));
        fs::write(
            &p,
            format!(
                "@powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%~dp0{name}.ps1\" %*\r\n"
            ),
        )
        .unwrap();
        p
    } else {
        let p = dir.join(format!("{name}.sh"));
        fs::write(
            &p,
            format!(
                "#!/bin/sh\n[ \"$1\" = hmac-sha384 ] || exit 2\ncase \"$2\" in slots|state|counter) ;; *) exit 2;; esac\nopenssl dgst -sha384 -mac HMAC -macopt hexkey:{hex} -r | cut -d' ' -f1\n"
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        p
    }
}

/// A helper that always fails (the hardware is gone or broken).
fn write_broken_helper(dir: &Path) -> PathBuf {
    let (name, body) = if cfg!(windows) {
        ("broken.cmd", "@exit /b 1\r\n")
    } else {
        ("broken.sh", "#!/bin/sh\nexit 1\n")
    };
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    }
    p
}

/// Hardware-held device keys, end to end: two devices provisioned with a
/// hardware key, one moved from a key file to hardware with `seal`, and the
/// refusals: another device's files, an older copy, the old key file and
/// the device's own key-file-era backup after the move, a broken helper.
#[test]
fn hardware_device_keys() {
    let s = Scratch::new("hwkey");
    let cli = Cli { dir: &s.0 };
    cli.ok(&strings(&["keygen", "app.key"]));
    cli.ok(&strings(&["sign-keygen", "pub.sign", "pub.pub"]));
    for r in 1..=3u64 {
        fs::write(s.path(&format!("app{r}.bin")), app(r)).unwrap();
        cli.ok(&strings(&[
            "pack",
            &format!("app{r}.bin"),
            &format!("app{r}.spk"),
            "--encrypt",
            "--key-file",
            "app.key",
            "--release",
            &r.to_string(),
        ]));
        cli.ok(&strings(&[
            "manifest",
            &format!("m{r}.spm"),
            &format!("app=app{r}.spk"),
            "--manifest-version",
            &r.to_string(),
            "--expires-in",
            "3600",
            "--sign-key",
            "pub.sign",
        ]));
    }
    for n in 0..3 {
        fs::create_dir_all(s.path(&format!("hw{n}"))).unwrap();
    }
    // Each device's "hardware" holds its own key.
    let helper = |n: usize| write_hw_helper(&s.path(&format!("hw{n}")), "key", 0x30 + n as u8);
    let helpers: Vec<String> = (0..3)
        .map(|n| helper(n).to_str().unwrap().to_string())
        .collect();
    let bind = |n: usize| {
        strings(&[
            "--device-key-helper",
            &helpers[n],
            "--counter",
            &format!("hw{n}/device.counter"),
        ])
    };
    let slot = |n: usize, cmd: &str, extra: &[&str]| -> Vec<String> {
        let mut a = strings(&[cmd]);
        a.extend(strings(extra));
        a.extend(strings(&[
            "--slots",
            &format!("hw{n}/slots"),
            "--key-file",
            "app.key",
        ]));
        a.extend(bind(n));
        a
    };
    let install = |n: usize, r: u64, binding: Vec<String>| -> Vec<String> {
        let mut a = strings(&[
            "slot-install",
            &format!("app{r}.spk"),
            "--manifest",
            &format!("m{r}.spm"),
            "--name",
            "app",
            "--state",
            &format!("hw{n}/device.state"),
            "--verify-key",
            "pub.pub",
            "--slots",
            &format!("hw{n}/slots"),
            "--key-file",
            "app.key",
        ]);
        a.extend(binding);
        a
    };
    let update = |n: usize, r: u64| {
        let out = cli.run(&install(n, r, bind(n)));
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{log}");
        assert!(log.contains("\"binding\":\"hardware_key+file\""), "{log}");
        cli.ok(&slot(
            n,
            "slot-start",
            &[&format!("hw{n}/app.out"), "--force"],
        ));
        cli.ok(&slot(n, "slot-commit", &[]));
        let status = cli.ok(&slot(n, "slot-status", &[]));
        assert!(status.contains(&format!("\"floor\":{r}")), "{status}");
    };
    let snapshot = |n: usize| {
        let mut out = vec![];
        walk(&s.path(&format!("hw{n}")), &s.0, &mut out);
        out.sort();
        out
    };
    let seal = |n: usize, extra: &[&str]| -> String {
        let mut a = strings(&[
            "seal",
            "--state",
            &format!("hw{n}/device.state"),
            "--slots",
            &format!("hw{n}/slots"),
            "--key-file",
            "app.key",
        ]);
        a.extend(bind(n));
        a.extend(strings(extra));
        let out = cli.run(&a);
        let log = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{log}");
        log
    };

    // Devices 0 and 1: provisioned with a hardware key from the start.
    for n in 0..2 {
        let log = seal(n, &[]);
        assert!(log.contains("\"binding\":\"hardware_key+file\""), "{log}");
        assert!(log.contains("\"counter_created\":true"), "{log}");
        update(n, 1);
    }

    // Device 2: a key-file device first, then moved to hardware.
    cli.ok(&strings(&["keygen", "hw2/device.key"]));
    let kf = strings(&[
        "--device-key",
        "hw2/device.key",
        "--counter",
        "hw2/device.counter",
    ]);
    let mut a = strings(&[
        "seal",
        "--state",
        "hw2/device.state",
        "--slots",
        "hw2/slots",
        "--key-file",
        "app.key",
    ]);
    a.extend(kf.clone());
    cli.ok(&a);
    cli.ok(&install(2, 1, kf.clone()));
    let key_file_era = s.path("hw2-keyfile");
    copy_dir(&s.path("hw2"), &key_file_era);
    let log = seal(2, &["--device-key", "hw2/device.key"]);
    assert!(log.contains("\"state\":\"resealed\""), "{log}");
    assert!(log.contains("\"slots\":\"resealed\""), "{log}");
    assert!(log.contains("\"counter_resealed\":true"), "{log}");
    // Sealing again changes nothing.
    let before = snapshot(2);
    let log = seal(2, &[]);
    assert!(log.contains("already sealed"), "{log}");
    assert_eq!(snapshot(2), before);
    // The trial installed under the key file runs under the hardware key.
    cli.ok(&slot(2, "slot-start", &["hw2/app.out", "--force"]));
    cli.ok(&slot(2, "slot-commit", &[]));
    // The old key file no longer opens anything; nor does the backup.
    let mut status_kf = strings(&[
        "slot-status",
        "--slots",
        "hw2/slots",
        "--key-file",
        "app.key",
    ]);
    status_kf.extend(kf.clone());
    let before = snapshot(2);
    cli.refused(&status_kf, AUTH_FAILED);
    cli.refused(&install(2, 2, kf.clone()), AUTH_FAILED);
    assert_eq!(snapshot(2), before);
    let current = s.path("hw2-current");
    copy_dir(&s.path("hw2"), &current);
    restore_update_files(&key_file_era, &s.path("hw2"));
    cli.refused(&slot(2, "slot-status", &[]), AUTH_FAILED);
    restore_update_files(&current, &s.path("hw2"));
    update(2, 2);

    // Release 2 on device 0; then an older copy of its files is refused.
    let old = s.path("hw0-r1");
    copy_dir(&s.path("hw0"), &old);
    update(0, 2);
    let now = s.path("hw0-r2");
    copy_dir(&s.path("hw0"), &now);
    restore_update_files(&old, &s.path("hw0"));
    cli.refused(&slot(0, "slot-status", &[]), ROLLBACK_REFUSED);
    restore_update_files(&now, &s.path("hw0"));

    // Device 0's files on device 1: device 1's hardware rejects them.
    let own1 = s.path("hw1-own");
    copy_dir(&s.path("hw1"), &own1);
    restore_update_files(&s.path("hw0"), &s.path("hw1"));
    cli.refused(&slot(1, "slot-status", &[]), AUTH_FAILED);
    cli.refused(&install(1, 3, bind(1)), AUTH_FAILED);
    restore_update_files(&own1, &s.path("hw1"));
    cli.ok(&slot(1, "slot-verify", &[]));

    // The hardware fails: key_missing, and nothing changes.
    let broken = write_broken_helper(&s.path("hw1"));
    let mut a = strings(&[
        "slot-status",
        "--slots",
        "hw1/slots",
        "--key-file",
        "app.key",
        "--device-key-helper",
        broken.to_str().unwrap(),
    ]);
    let before = snapshot(1);
    cli.refused(&a, KEY_MISSING);
    let mut inst = install(1, 3, vec![]);
    inst.extend(strings(&["--device-key-helper", broken.to_str().unwrap()]));
    cli.refused(&inst, KEY_MISSING);
    assert_eq!(snapshot(1), before);

    // Bad options: both key kinds outside seal, a relative helper, and a
    // helper with a device key set in the environment.
    a.extend(strings(&["--device-key", "hw2/device.key"]));
    cli.refused(&a, USAGE);
    cli.refused(
        &strings(&[
            "slot-status",
            "--slots",
            "hw1/slots",
            "--key-file",
            "app.key",
            "--device-key-helper",
            "key.cmd",
        ]),
        USAGE,
    );
    let out = cli.run_env(
        &slot(1, "slot-status", &[]),
        &[("STROKEPACK_DEVICE_KEY", "hw2/device.key")],
    );
    assert_eq!(
        out.status.code(),
        Some(KEY_MISSING),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Copies a device folder (all its files) to `to`.
fn copy_dir(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    let mut files = vec![];
    walk(from, from, &mut files);
    for (name, bytes) in files {
        let p = to.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
}

/// Puts back a device's state file and slots (not its key, counter or
/// helpers) from a folder saved with `copy_dir`.
fn restore_update_files(from: &Path, device: &Path) {
    copy_update_files_into(from, device);
}
