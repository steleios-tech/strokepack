//! Delta packs and the hash floor, run against the real `strokepack` binary.
//!
//! A delta pack (`--base`) is read and written under the same suite floor as
//! any other pack: SHA-384 unless the operator lowers it on purpose.
//!
//! - `pack --base` refuses a SHA-256 base by default (exit 10), and accepts
//!   it only when the output itself is SHA-256 (`--hash sha256`).
//! - A stronger base is always accepted.
//! - `unpack --base` refuses a SHA-256 delta or base unless `--min-hash
//!   sha256`, and then restores the exact bytes.
//! - Every refusal writes nothing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const AUTH_FAILED: i32 = 10;

const SECRET_VARS: [&str; 5] = [
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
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

fn run(key: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_strokepack"));
    for v in SECRET_VARS {
        cmd.env_remove(v);
    }
    cmd.env("STROKEPACK_KEY_FILE", key);
    cmd.args(args).output().expect("run strokepack")
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

#[test]
fn delta_packs_follow_the_hash_floor() {
    let dir = Scratch::new("delta-floor");
    let key = dir.path("pack.key");
    let keygen = Command::new(env!("CARGO_BIN_EXE_strokepack"))
        .args(["keygen", s(&key)])
        .output()
        .expect("run keygen");
    assert_eq!(code(&keygen), 0, "keygen");

    let base_txt = dir.path("base.txt");
    let new_txt = dir.path("new.txt");
    let base_line = "release one: the quick brown fox jumps over the lazy dog\n";
    fs::write(&base_txt, base_line.repeat(200)).unwrap();
    fs::write(&new_txt, format!("{}release two\n", base_line.repeat(200))).unwrap();

    // Bases in each suite.
    let base256 = dir.path("base256.spk");
    let base384 = dir.path("base384.spk");
    let b256 = run(
        &key,
        &[
            "pack",
            s(&base_txt),
            s(&base256),
            "--encrypt",
            "--hash",
            "sha256",
        ],
    );
    assert_eq!(code(&b256), 0, "{}", String::from_utf8_lossy(&b256.stderr));
    let b384 = run(&key, &["pack", s(&base_txt), s(&base384), "--encrypt"]);
    assert_eq!(code(&b384), 0, "{}", String::from_utf8_lossy(&b384.stderr));

    // Default output (SHA-384) refuses a SHA-256 base and writes nothing.
    let refused = dir.path("refused.spk");
    let out = run(
        &key,
        &[
            "pack",
            s(&new_txt),
            s(&refused),
            "--encrypt",
            "--base",
            s(&base256),
        ],
    );
    assert_eq!(code(&out), AUTH_FAILED, "SHA-384 delta on a SHA-256 base");
    assert!(!refused.exists(), "a refusal writes nothing");

    // SHA-512 output refuses it too: the floor never drops below SHA-384
    // unless the output itself is SHA-256.
    let out = run(
        &key,
        &[
            "pack",
            s(&new_txt),
            s(&refused),
            "--encrypt",
            "--hash",
            "sha512",
            "--base",
            s(&base256),
        ],
    );
    assert_eq!(code(&out), AUTH_FAILED, "SHA-512 delta on a SHA-256 base");
    assert!(!refused.exists(), "a refusal writes nothing");

    // An explicit SHA-256 output may build on a SHA-256 base.
    let delta256 = dir.path("delta256.spk");
    let out = run(
        &key,
        &[
            "pack",
            s(&new_txt),
            s(&delta256),
            "--encrypt",
            "--hash",
            "sha256",
            "--base",
            s(&base256),
        ],
    );
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));

    // A stronger base is accepted by any output.
    let delta384 = dir.path("delta384.spk");
    let out = run(
        &key,
        &[
            "pack",
            s(&new_txt),
            s(&delta384),
            "--encrypt",
            "--base",
            s(&base384),
        ],
    );
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let delta_mixed = dir.path("delta-mixed.spk");
    let out = run(
        &key,
        &[
            "pack",
            s(&new_txt),
            s(&delta_mixed),
            "--encrypt",
            "--hash",
            "sha256",
            "--base",
            s(&base384),
        ],
    );
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));

    // unpack: SHA-256 is refused by default and accepted with --min-hash sha256.
    let restored = dir.path("restored.txt");
    let out = run(
        &key,
        &["unpack", s(&delta256), s(&restored), "--base", s(&base256)],
    );
    assert_eq!(
        code(&out),
        AUTH_FAILED,
        "SHA-256 delta under the default floor"
    );
    assert!(!restored.exists(), "a refusal writes nothing");
    let out = run(
        &key,
        &[
            "unpack",
            s(&delta256),
            s(&restored),
            "--base",
            s(&base256),
            "--min-hash",
            "sha256",
        ],
    );
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read(&restored).unwrap(), fs::read(&new_txt).unwrap());

    // A SHA-384 delta on a SHA-384 base restores under the default floor.
    let restored384 = dir.path("restored384.txt");
    let out = run(
        &key,
        &[
            "unpack",
            s(&delta384),
            s(&restored384),
            "--base",
            s(&base384),
        ],
    );
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read(&restored384).unwrap(), fs::read(&new_txt).unwrap());

    // A mixed delta (SHA-256 output, SHA-384 base) still needs the lowered
    // floor for its own suite.
    let restored_mixed = dir.path("restored-mixed.txt");
    let out = run(
        &key,
        &[
            "unpack",
            s(&delta_mixed),
            s(&restored_mixed),
            "--base",
            s(&base384),
        ],
    );
    assert_eq!(
        code(&out),
        AUTH_FAILED,
        "SHA-256 delta under the default floor"
    );
    assert!(!restored_mixed.exists(), "a refusal writes nothing");
}
