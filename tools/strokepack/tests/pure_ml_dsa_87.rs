//! End-to-end: pure ML-DSA-87 signing (no Ed25519 part), the form CNSA 2.0
//! specifies, run against the real `strokepack` binary.
//!
//! 1. `sign-keygen --pure-ml-dsa-87` writes key files under their own
//!    header, with no Ed25519 line.
//! 2. A pack signed with a pure key unpacks with the pure verify key, and a
//!    changed byte is refused.
//! 3. Fail closed in every direction: a pure device refuses Ed25519, hybrid
//!    ML-DSA-65 and hybrid ML-DSA-87 packs; Ed25519 and hybrid devices refuse
//!    pure packs.
//! 4. A trust root whose root and role keys are all pure ML-DSA-87 (with
//!    SHA-384) authorizes a manifest signed by the pure role key; a manifest
//!    signed by a hybrid key it doesn't list is refused.
//! 5. A fleet rotates from hybrid ML-DSA-87 root keys to pure ones: the new
//!    root needs the old root keys' approval, and after the move a manifest
//!    by the old hybrid role key is refused.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400;
/// Exit code for a signature that is missing, of the wrong scheme or
/// invalid (docs/exit-codes.md).
const SIGNATURE_FAILED: i32 = 17;

const SECRET_VARS: [&str; 4] = [
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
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

struct Cli<'a> {
    dir: &'a Path,
}

impl Cli<'_> {
    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_strokepack"));
        cmd.args(args).current_dir(self.dir);
        for var in SECRET_VARS {
            cmd.env_remove(var);
        }
        cmd.output().expect("run strokepack")
    }

    fn ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "strokepack {args:?} failed with {:?}\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn refused_any(&self, args: &[&str]) {
        let out = self.run(args);
        assert!(
            !out.status.success(),
            "strokepack {args:?} should have been refused"
        );
    }

    /// `sign-keygen <name>.sign <name>.pub` with an optional scheme flag.
    fn keys(&self, name: &str, flag: Option<&str>) {
        let (sk, pk) = (format!("{name}.sign"), format!("{name}.pub"));
        let mut args = vec!["sign-keygen", sk.as_str(), pk.as_str()];
        args.extend(flag);
        self.ok(&args);
    }

    /// Packs `app.env` into `<out>`, encrypted and signed with `<signer>.sign`.
    fn pack(&self, out: &str, signer: &str) {
        let key = format!("{signer}.sign");
        self.ok(&[
            "pack",
            "app.env",
            out,
            "--encrypt",
            "--key-file",
            "app.key",
            "--sign-key",
            &key,
            "--force",
        ]);
    }

    fn unpack(&self, pack: &str, verifier: &str) -> Output {
        let key = format!("{verifier}.pub");
        self.run(&[
            "unpack",
            pack,
            "out.env",
            "--force",
            "--key-file",
            "app.key",
            "--verify-key",
            &key,
        ])
    }
}

const PURE: Option<&str> = Some("--pure-ml-dsa-87");
const HYBRID_87: Option<&str> = Some("--ml-dsa-87");

#[test]
fn pure_ml_dsa_87_packs_and_key_files() {
    let s = Scratch::new("pure87-packs");
    let cli = Cli { dir: &s.0 };
    cli.ok(&["keygen", "app.key"]);
    fs::write(s.path("app.env"), "MODE=cnsa\n").unwrap();
    cli.keys("pure", PURE);
    cli.keys("pure2", PURE);
    cli.keys("hy87", HYBRID_87);
    cli.keys("hy65", None);
    cli.keys("classic", Some("--classic"));

    // 1. Key files: own header, one ML-DSA-87 line, no Ed25519.
    let sk = fs::read_to_string(s.path("pure.sign")).unwrap();
    let pk = fs::read_to_string(s.path("pure.pub")).unwrap();
    assert!(
        sk.starts_with("strokepack pq-sign-key v1\nml-dsa-87 "),
        "{sk}"
    );
    assert!(pk.starts_with("strokepack pq-verify-key v1\nml-dsa-87 "));
    assert!(!sk.contains("ed25519") && !pk.contains("ed25519"));
    assert_eq!(pk.trim_end().lines().nth(1).unwrap().len(), 10 + 2 * 2592);
    // Asking for two schemes at once is a usage error.
    let out = cli.run(&[
        "sign-keygen",
        "x.sign",
        "x.pub",
        "--pure-ml-dsa-87",
        "--ml-dsa-87",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!s.path("x.sign").exists());

    // 2. Round trip, and the pack log names the scheme.
    let out = cli.ok(&[
        "pack",
        "app.env",
        "pure.spk",
        "--encrypt",
        "--key-file",
        "app.key",
        "--sign-key",
        "pure.sign",
    ]);
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(log.contains("\"ml-dsa-87\""), "{log}");
    assert!(cli.unpack("pure.spk", "pure").status.success());
    assert_eq!(fs::read(s.path("out.env")).unwrap(), b"MODE=cnsa\n");
    // Another pure key: refused.
    assert_eq!(
        cli.unpack("pure.spk", "pure2").status.code(),
        Some(SIGNATURE_FAILED)
    );
    // Any changed stroke: refused (bytes of the stroke file, away from the
    // ends so the file stays well formed strokes).
    let strokes = fs::read(s.path("pure.spk")).unwrap();
    for at in [40, strokes.len() / 2, strokes.len() - 40] {
        let mut bad = strokes.clone();
        let i = (at..bad.len())
            .find(|&i| bad[i] != b' ' && bad[i] != b'\n')
            .unwrap();
        // Swap one stroke glyph for another stroke glyph.
        let glyph = bad[i];
        bad[i] = if glyph == b'-' { b'|' } else { b'-' };
        fs::write(s.path("bad.spk"), &bad).unwrap();
        assert!(!cli.unpack("bad.spk", "pure").status.success(), "byte {i}");
    }

    // 3. Fail closed in every direction.
    for other in ["classic", "hy65", "hy87"] {
        let pack = format!("{other}.spk");
        cli.pack(&pack, other);
        let out = cli.unpack(&pack, "pure");
        assert_eq!(out.status.code(), Some(SIGNATURE_FAILED), "{other}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("requires ml-dsa-87"), "{other}: {err}");
        assert_eq!(
            cli.unpack("pure.spk", other).status.code(),
            Some(SIGNATURE_FAILED),
            "a {other} device must refuse a pure pack"
        );
    }
    // Unsigned packs are refused by a pure device too.
    cli.ok(&[
        "pack",
        "app.env",
        "plain.spk",
        "--encrypt",
        "--key-file",
        "app.key",
    ]);
    assert_eq!(
        cli.unpack("plain.spk", "pure").status.code(),
        Some(SIGNATURE_FAILED)
    );
}

fn root_spec(version: u32, keys: [&str; 3], role: &str, hash: &str) -> String {
    format!(
        "version {version}\nexpires-in {}\nthreshold 2\n\
         root-key {}.pub\nroot-key {}.pub\nroot-key {}.pub\n\
         role app keys {role}.pub prefixes app/\nhash {hash}\n",
        365 * DAY,
        keys[0],
        keys[1],
        keys[2]
    )
}

fn make_root(cli: &Cli, s: &Scratch, file: &str, spec: &str, signers: &[&str]) {
    let spec_file = format!("{file}.spec");
    fs::write(s.path(&spec_file), spec).unwrap();
    cli.ok(&["root", file, &spec_file]);
    for signer in signers {
        let key = format!("{signer}.sign");
        cli.ok(&["root-sign", file, file, "--sign-key", &key, "--force"]);
    }
}

fn make_manifest(cli: &Cli, out: &str, version: u32, signer: &str) {
    let key = format!("{signer}.sign");
    cli.ok(&[
        "manifest",
        out,
        "app/app.env=app.spk",
        "--manifest-version",
        &version.to_string(),
        "--expires-in",
        &(30 * DAY).to_string(),
        "--sign-key",
        &key,
        "--force",
    ]);
}

fn install(cli: &Cli, manifest: &str) -> Output {
    cli.run(&[
        "unpack",
        "app.spk",
        "out.env",
        "--force",
        "--manifest",
        manifest,
        "--name",
        "app/app.env",
        "--state",
        "device.state",
        "--trust",
        "device.spt",
        "--key-file",
        "app.key",
    ])
}

#[test]
fn pure_ml_dsa_87_trust_roots_manifests_and_rotation() {
    let s = Scratch::new("pure87-roots");
    let cli = Cli { dir: &s.0 };
    cli.ok(&["keygen", "app.key"]);
    fs::write(s.path("app.env"), "MODE=cnsa\n").unwrap();
    cli.ok(&[
        "pack",
        "app.env",
        "app.spk",
        "--encrypt",
        "--key-file",
        "app.key",
        "--release",
        "1",
        "--hash",
        "sha384",
    ]);
    for k in ["ha", "hb", "hc", "hrole"] {
        cli.keys(k, HYBRID_87);
    }
    for k in ["pa", "pb", "pc", "prole"] {
        cli.keys(k, PURE);
    }

    // 4. Root 1: hybrid ML-DSA-87 keys. The device installs it and takes a
    //    manifest by the hybrid role key.
    make_root(
        &cli,
        &s,
        "root-v1.spt",
        &root_spec(1, ["ha", "hb", "hc"], "hrole", "sha384"),
        &["ha", "hb"],
    );
    fs::copy(s.path("root-v1.spt"), s.path("device.spt")).unwrap();
    make_manifest(&cli, "m1.spm", 1, "hrole");
    let out = install(&cli, "m1.spm");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. Root 2 moves every key to pure ML-DSA-87. Signed by the new keys
    //    alone it is refused; with the old root keys' approval it is taken.
    make_root(
        &cli,
        &s,
        "root-v2-new-only.spt",
        &root_spec(2, ["pa", "pb", "pc"], "prole", "sha384"),
        &["pa", "pb"],
    );
    let before = fs::read(s.path("device.spt")).unwrap();
    cli.refused_any(&["trust", "device.spt", "root-v2-new-only.spt"]);
    assert_eq!(fs::read(s.path("device.spt")).unwrap(), before);
    make_root(
        &cli,
        &s,
        "root-v2.spt",
        &root_spec(2, ["pa", "pb", "pc"], "prole", "sha384"),
        &["ha", "hb", "pa", "pb"],
    );
    cli.ok(&["trust", "device.spt", "root-v2.spt"]);

    // Under root 2, the pure role key's manifest installs...
    make_manifest(&cli, "m2.spm", 2, "prole");
    let out = install(&cli, "m2.spm");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // ...and a newer manifest by the old hybrid role key is refused.
    make_manifest(&cli, "m3-old-role.spm", 3, "hrole");
    let state = fs::read(s.path("device.state")).unwrap();
    let out = install(&cli, "m3-old-role.spm");
    assert_eq!(
        out.status.code(),
        Some(SIGNATURE_FAILED),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(s.path("device.state")).unwrap(),
        state,
        "nothing changed"
    );
    // The device never moves back to the hybrid root: an older root is
    // skipped and nothing is written.
    let trusted = fs::read(s.path("device.spt")).unwrap();
    let out = cli.ok(&["trust", "device.spt", "root-v1.spt"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("\"changed\":false"));
    assert_eq!(fs::read(s.path("device.spt")).unwrap(), trusted);
}
