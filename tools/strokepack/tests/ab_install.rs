//! End-to-end scenario: A/B install on one device, run against the real
//! `strokepack` binary.
//!
//! 1. A fresh device has nothing to run; release 1 is installed, started and
//!    committed (provisioning).
//! 2. Release 2 goes into the other slot as a trial, runs, and is committed.
//! 3. Release 3 is started without a commit until its starts run out: the
//!    device falls back to release 2 by itself.
//! 4. Release 4 is started, its health check fails, and the caller aborts it.
//! 5. Refused without any change: a release below the floor, a replayed
//!    manifest, a delta pack, a passphrase pack, a commit with no trial.
//! 6. Tampering: a changed trial pack falls back; a changed committed pack, a
//!    changed record, swapped slot folders, a deleted record, a wrong key and
//!    a second command at the same time are all refused.
//!
//! After every refusal the test checks that the device's files are exactly
//! as before (fail closed).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

/// Exit codes (docs/exit-codes.md).
const AUTH_FAILED: i32 = 10;
const KEY_MISSING: i32 = 11;
const ROLLBACK_REFUSED: i32 = 12;
const WRONG_BASE: i32 = 13;
const SIGNATURE_FAILED: i32 = 17;
const IO_ERROR: i32 = 15;
const NO_VALID_SLOT: i32 = 19;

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
    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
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

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    /// Runs a step that must succeed, and returns its stdout.
    fn ok(&self, args: &[&str]) -> Vec<u8> {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "strokepack {args:?} failed with {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// Runs a step that must be refused with exit code `code`.
    fn refused(&self, args: &[&str], code: i32) -> Output {
        let out = self.run(args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "strokepack {args:?} should exit {code}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }
}

/// Every file of the device, read byte for byte (temp files included; the
/// lock file is checked to be empty).
fn snapshot(s: &Scratch) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries {
            let p = e.expect("dir entry").path();
            if p.is_dir() {
                walk(&p, base, out);
            } else if p.file_name().is_some_and(|n| n == "slots.lock") {
                // Always empty; and on Windows a held lock blocks reading it.
                assert_eq!(fs::metadata(&p).expect("lock file").len(), 0);
            } else {
                let name = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                out.push((name, fs::read(&p).expect("read device file")));
            }
        }
    }
    let mut out = vec![];
    walk(&s.path("slots"), &s.0, &mut out);
    for f in ["device.state", "app.out"] {
        if let Ok(b) = fs::read(s.path(f)) {
            out.push((f.into(), b));
        }
    }
    out.sort();
    out
}

fn app(release: u64) -> Vec<u8> {
    format!(
        "#!/bin/sh\necho release {release}\n{}\n",
        "x".repeat(200 * release as usize)
    )
    .into_bytes()
}

/// The fields of `slot-status` this test reads (a small, strict extraction:
/// the output is one line of JSON that strokepack writes itself).
struct Status {
    json: String,
}

impl Status {
    fn get(cli: &Cli) -> Status {
        let out = cli.ok(&["slot-status", "--slots", "slots", "--key-file", "app.key"]);
        let json = String::from_utf8(out).expect("UTF-8 status");
        assert!(
            json.starts_with("{\"format\":1,") && json.ends_with("}}}\n"),
            "{json}"
        );
        assert!(
            !json.contains("plain"),
            "status must not show the data hash"
        );
        Status { json }
    }

    fn has(&self, fragment: &str) -> bool {
        self.json.contains(fragment)
    }

    fn expect(&self, fragments: &[&str]) {
        for f in fragments {
            assert!(self.has(f), "status lacks {f}: {}", self.json);
        }
    }
}

fn flip_byte(path: &Path, at_end: usize) {
    let mut b = fs::read(path).expect("read file to change");
    let i = b.len() - 1 - at_end;
    b[i] ^= 0x01;
    fs::write(path, b).expect("write changed file");
}

#[test]
fn ab_install_trial_commit_fallback_and_tampering() {
    let s = Scratch::new("ab");
    let cli = Cli { dir: &s.0 };

    // Build side: a device key, a signing key, releases 1 to 4, manifests.
    cli.ok(&["keygen", "app.key"]);
    cli.ok(&["keygen", "other.key"]);
    cli.ok(&["sign-keygen", "pub.sign", "pub.pub"]);
    for r in 1..=4u64 {
        fs::write(s.path(&format!("app{r}.bin")), app(r)).unwrap();
        let rel = r.to_string();
        cli.ok(&[
            "pack",
            &format!("app{r}.bin"),
            &format!("app{r}.spk"),
            "--encrypt",
            "--key-file",
            "app.key",
            "--release",
            &rel,
        ]);
    }
    let manifest = |version: u64, pack: &str| -> String {
        let file = format!("m{version}.spm");
        cli.ok(&[
            "manifest",
            &file,
            &format!("app={pack}"),
            "--manifest-version",
            &version.to_string(),
            "--expires-in",
            "3600",
            "--sign-key",
            "pub.sign",
        ]);
        file
    };
    let install_args = |pack: &str, m: &str| -> Vec<String> {
        [
            "slot-install",
            pack,
            "--slots",
            "slots",
            "--manifest",
            m,
            "--name",
            "app",
            "--state",
            "device.state",
            "--verify-key",
            "pub.pub",
            "--key-file",
            "app.key",
        ]
        .iter()
        .map(|a| a.to_string())
        .collect()
    };
    let install = |pack: &str, m: &str, extra: &[&str]| {
        let mut a = install_args(pack, m);
        a.extend(extra.iter().map(|x| x.to_string()));
        cli.ok(&a.iter().map(String::as_str).collect::<Vec<_>>());
    };
    let install_refused = |pack: &str, m: &str, code: i32| {
        let before = snapshot(&s);
        let a = install_args(pack, m);
        cli.refused(&a.iter().map(String::as_str).collect::<Vec<_>>(), code);
        assert_eq!(snapshot(&s), before, "a refused install changed the device");
    };
    const START: [&str; 6] = [
        "slot-start",
        "-",
        "--slots",
        "slots",
        "--key-file",
        "app.key",
    ];
    const COMMIT: [&str; 5] = ["slot-commit", "--slots", "slots", "--key-file", "app.key"];
    const ABORT: [&str; 5] = ["slot-abort", "--slots", "slots", "--key-file", "app.key"];
    const VERIFY: [&str; 5] = ["slot-verify", "--slots", "slots", "--key-file", "app.key"];
    let start = || cli.ok(&START);
    let refused_unchanged = |args: &[&str], code: i32| {
        let before = snapshot(&s);
        cli.refused(args, code);
        assert_eq!(snapshot(&s), before, "{args:?} changed the device");
    };

    // 1. Fresh device: nothing to run, nothing to commit or abort.
    Status::get(&cli).expect(&[
        "\"generation\":0",
        "\"committed\":null",
        "\"floor\":0",
        "\"trial\":null",
    ]);
    cli.refused(&START, NO_VALID_SLOT);
    let out = cli.refused(&VERIFY, NO_VALID_SLOT);
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"clean\":false"));
    refused_unchanged(&COMMIT, AUTH_FAILED);
    refused_unchanged(&ABORT, AUTH_FAILED);
    // Every slot command needs the key file.
    refused_unchanged(&["slot-status", "--slots", "slots"], KEY_MISSING);

    // Provision release 1: install, start, commit.
    let m1 = manifest(1, "app1.spk");
    install("app1.spk", &m1, &[]);
    Status::get(&cli).expect(&[
        "\"committed\":null",
        "\"trial\":{\"slot\":\"a\",\"attempts_left\":3,\"attempts_used\":0}",
        "\"a\":{\"status\":\"installed\",\"release\":1,\"manifest_version\":1",
    ]);
    // A slot holds the pack exactly as received, still encrypted.
    assert_eq!(
        fs::read(s.path("slots/a/pack.bin")).unwrap()[..3],
        *b"SPK",
        "pack.bin is the decoded, encrypted pack"
    );
    refused_unchanged(&COMMIT, AUTH_FAILED); // not started yet
    assert_eq!(start(), app(1));
    cli.ok(&COMMIT);
    Status::get(&cli).expect(&["\"committed\":\"a\"", "\"floor\":1", "\"trial\":null"]);

    // 2. Release 2 into slot b, as a trial with 2 starts; run it; commit.
    let m2 = manifest(2, "app2.spk");
    install("app2.spk", &m2, &["--attempts", "2"]);
    Status::get(&cli).expect(&[
        "\"committed\":\"a\"",
        "\"trial\":{\"slot\":\"b\",\"attempts_left\":2,\"attempts_used\":0}",
    ]);
    assert_eq!(start(), app(2));
    cli.ok(&COMMIT);
    Status::get(&cli).expect(&["\"committed\":\"b\"", "\"floor\":2", "\"trial\":null"]);
    // Writing to a file: refused without --force when it exists.
    cli.ok(&[
        "slot-start",
        "app.out",
        "--slots",
        "slots",
        "--key-file",
        "app.key",
    ]);
    assert_eq!(fs::read(s.path("app.out")).unwrap(), app(2));
    cli.refused(
        &[
            "slot-start",
            "app.out",
            "--slots",
            "slots",
            "--key-file",
            "app.key",
        ],
        IO_ERROR,
    );
    cli.ok(&[
        "slot-start",
        "app.out",
        "--slots",
        "slots",
        "--key-file",
        "app.key",
        "--force",
    ]);

    // 3. Release 3 with 2 starts and no commit: the third start falls back.
    let m3 = manifest(3, "app3.spk");
    install("app3.spk", &m3, &["--attempts", "2"]);
    assert_eq!(start(), app(3));
    assert_eq!(start(), app(3));
    assert_eq!(start(), app(2), "out of starts: the committed release runs");
    Status::get(&cli).expect(&[
        "\"committed\":\"b\"",
        "\"floor\":2",
        "\"trial\":null",
        "\"a\":{\"status\":\"failed\",\"release\":3",
    ]);
    refused_unchanged(&COMMIT, AUTH_FAILED); // the failed trial can't be committed

    // 4. Release 4 into the failed slot; its health check fails: abort.
    let m4 = manifest(4, "app4.spk");
    install("app4.spk", &m4, &[]);
    assert_eq!(start(), app(4));
    cli.ok(&ABORT);
    assert_eq!(start(), app(2));
    Status::get(&cli).expect(&["\"committed\":\"b\"", "\"floor\":2"]);

    // 5. Refusals that change nothing.
    // A newer, genuine manifest that lists a release below the floor.
    let m5 = manifest(5, "app1.spk");
    install_refused("app1.spk", &m5, ROLLBACK_REFUSED);
    // A replayed older manifest (the device state remembers version 4).
    install_refused("app2.spk", &m2, ROLLBACK_REFUSED);
    // A delta pack: slots hold full packs only.
    cli.ok(&[
        "pack",
        "app3.bin",
        "delta.spk",
        "--encrypt",
        "--key-file",
        "app.key",
        "--release",
        "3",
        "--base",
        "app2.spk",
    ]);
    let m6 = manifest(6, "delta.spk");
    install_refused("delta.spk", &m6, WRONG_BASE);
    // A passphrase pack: a slot can only be re-checked with the key file.
    let out = cli.run_env(
        &[
            "pack",
            "app3.bin",
            "pass.spk",
            "--encrypt",
            "--release",
            "3",
        ],
        &[("STROKEPACK_PASSPHRASE", "correct horse battery staple")],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let m7 = manifest(7, "pass.spk");
    install_refused("pass.spk", &m7, KEY_MISSING);
    // A pack the manifest doesn't list.
    install_refused("app3.spk", &m4, SIGNATURE_FAILED);
    // No trial to commit or abort.
    refused_unchanged(&COMMIT, AUTH_FAILED);
    refused_unchanged(&ABORT, AUTH_FAILED);

    // 6. Tampering.
    // a. A changed trial pack: the trial is marked failed, release 2 runs.
    let m8 = manifest(8, "app3.spk");
    install("app3.spk", &m8, &[]);
    flip_byte(&s.path("slots/a/pack.bin"), 10);
    assert_eq!(start(), app(2));
    Status::get(&cli).expect(&[
        "\"trial\":null",
        "\"a\":{\"status\":\"failed\",\"release\":3",
    ]);

    // b. A changed committed pack: nothing runs, the record is unchanged.
    let good_b = fs::read(s.path("slots/b/pack.bin")).unwrap();
    flip_byte(&s.path("slots/b/pack.bin"), 10);
    let gen_before = Status::get(&cli).json;
    let out = cli.refused(&START, NO_VALID_SLOT);
    assert!(
        out.stdout.is_empty(),
        "nothing may be written when no slot is valid"
    );
    // Only the generation moved (the start was recorded before the check).
    let after = Status::get(&cli).json;
    assert_ne!(gen_before, after);
    assert!(after.contains("\"committed\":\"b\""));
    fs::write(s.path("slots/b/pack.bin"), &good_b).unwrap();
    assert_eq!(start(), app(2));

    // c. A changed or truncated record is refused by every command.
    let record = s.path("slots/slots.record");
    let good_record = fs::read(&record).unwrap();
    for at in [0, 60, 200, good_record.len() - 1] {
        flip_byte(&record, at);
        for cmd in [
            &START[..],
            &COMMIT,
            &ABORT,
            &["slot-status", "--slots", "slots", "--key-file", "app.key"],
        ] {
            refused_unchanged(cmd, AUTH_FAILED);
        }
        fs::write(&record, &good_record).unwrap();
    }
    fs::write(&record, &good_record[..good_record.len() - 1]).unwrap();
    refused_unchanged(&START, AUTH_FAILED);
    let mut longer = good_record.clone();
    longer.push(0);
    fs::write(&record, &longer).unwrap();
    refused_unchanged(&START, AUTH_FAILED);
    fs::write(&record, &good_record).unwrap();

    // d. The wrong key: the record doesn't verify.
    refused_unchanged(
        &[
            "slot-start",
            "-",
            "--slots",
            "slots",
            "--key-file",
            "other.key",
        ],
        AUTH_FAILED,
    );

    // e. A deleted record is not a fresh device.
    fs::remove_file(&record).unwrap();
    refused_unchanged(&START, AUTH_FAILED);
    install_refused("app4.spk", &manifest(9, "app4.spk"), AUTH_FAILED);
    fs::write(&record, &good_record).unwrap();

    // f. Swapped slot folders: neither slot matches the record.
    let m10 = manifest(10, "app4.spk");
    install("app4.spk", &m10, &[]);
    fs::rename(s.path("slots/a"), s.path("slots/tmp-swap")).unwrap();
    fs::rename(s.path("slots/b"), s.path("slots/a")).unwrap();
    fs::rename(s.path("slots/tmp-swap"), s.path("slots/b")).unwrap();
    let out = cli.refused(&START, NO_VALID_SLOT);
    assert!(out.stdout.is_empty());
    fs::rename(s.path("slots/a"), s.path("slots/tmp-swap")).unwrap();
    fs::rename(s.path("slots/b"), s.path("slots/a")).unwrap();
    fs::rename(s.path("slots/tmp-swap"), s.path("slots/b")).unwrap();
    // The swapped trial was marked failed; the committed release still runs.
    assert_eq!(start(), app(2));
    Status::get(&cli).expect(&[
        "\"trial\":null",
        "\"a\":{\"status\":\"failed\",\"release\":4",
    ]);

    // g. Leftovers from a crash between steps don't change anything.
    fs::write(s.path("slots/slots.tmp4242"), b"half a record").unwrap();
    fs::write(s.path("slots/a/pack.tmp4242"), b"half a pack").unwrap();
    assert_eq!(start(), app(2));

    // h. A second command while one holds the lock is refused, not queued.
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(s.path("slots/slots.lock"))
        .unwrap();
    lock.try_lock().expect("the test takes the lock");
    refused_unchanged(&START, IO_ERROR);
    refused_unchanged(
        &["slot-status", "--slots", "slots", "--key-file", "app.key"],
        IO_ERROR,
    );
    drop(lock);
    assert_eq!(start(), app(2));

    // A missing committed pack: nothing runs.
    fs::rename(s.path("slots/b/pack.bin"), s.path("b.bak")).unwrap();
    cli.refused(&START, NO_VALID_SLOT);
    fs::rename(s.path("b.bak"), s.path("slots/b/pack.bin")).unwrap();

    // After all of it, the device recovers by a normal update.
    let m11 = manifest(11, "app4.spk");
    install("app4.spk", &m11, &["--attempts", "1"]);

    // Pre-flight (slot-verify): re-proves the committed slot and the trial,
    // and changes nothing, not even the generation.
    let before = snapshot(&s);
    let report = String::from_utf8(cli.ok(&VERIFY)).unwrap();
    assert!(
        report.starts_with("{\"format\":1,\"clean\":true,")
            && report.contains("\"committed\":{\"slot\":\"b\",\"release\":2,\"ok\":true}")
            && report.contains("\"trial\":{\"slot\":\"a\",\"release\":4,\"ok\":true}"),
        "{report}"
    );
    assert_eq!(snapshot(&s), before, "slot-verify changed the device");
    // A damaged trial: not clean, reported, and still nothing changed (the
    // trial is not marked failed by a pre-flight check).
    let trial_pack = s.path("slots/a/pack.bin");
    let good_a = fs::read(&trial_pack).unwrap();
    flip_byte(&trial_pack, 3);
    let before = snapshot(&s);
    let out = cli.refused(&VERIFY, NO_VALID_SLOT);
    let report = String::from_utf8(out.stdout).unwrap();
    assert!(
        report.contains("\"clean\":false")
            && report.contains("\"committed\":{\"slot\":\"b\",\"release\":2,\"ok\":true}")
            && report.contains(
                "\"trial\":{\"slot\":\"a\",\"release\":4,\"ok\":false,\"code\":\"auth_failed\""
            ),
        "{report}"
    );
    assert_eq!(snapshot(&s), before);
    fs::write(&trial_pack, &good_a).unwrap();
    // A damaged committed slot: not clean.
    let committed_pack = s.path("slots/b/pack.bin");
    let good_b = fs::read(&committed_pack).unwrap();
    flip_byte(&committed_pack, 3);
    let out = cli.refused(&VERIFY, NO_VALID_SLOT);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("\"committed\":{\"slot\":\"b\",\"release\":2,\"ok\":false")
    );
    fs::write(&committed_pack, &good_b).unwrap();
    cli.ok(&VERIFY);

    assert_eq!(start(), app(4));
    cli.ok(&COMMIT);
    Status::get(&cli).expect(&["\"committed\":\"a\"", "\"floor\":4", "\"trial\":null"]);
    assert_eq!(start(), app(4));
}
