//! End-to-end scenario: one publisher, a mixed fleet with devices at
//! different stages, run against the real `strokepack` binary. The same
//! scenario is modelled and proved in `formal/Formal/FleetScenario.lean`.
//!
//! **Devices that hold a verify key** (no trust root), one per scheme:
//! Ed25519, hybrid ML-DSA-65, hybrid ML-DSA-87, pure ML-DSA-87, each from its
//! own build key. Every release ships in all four schemes; each device takes
//! its own and refuses the other three. (An Ed25519 device takes a hybrid
//! pack only when its Ed25519 half is by the device's own Ed25519 key, the
//! migration path; that pairing is tested in `signing.rs`,
//! `cross_level_pairings`. With unrelated keys it is refused.)
//!
//! **Devices on trust roots**, at different stages of a rotation from root 1
//! (hybrid ML-DSA-65 keys, SHA-256) to root 2 (hybrid ML-DSA-87, SHA-384) to
//! root 3 (pure ML-DSA-87, SHA-384):
//!
//! * `t-offline` stays on root 1 for the whole rollout, then catches up in
//!   one step through roots 2 and 3;
//! * `t-step` follows each rotation as it is published;
//! * `t-new` is provisioned straight on root 3;
//! * `t-attacked` is offered a chain with a gap, a root signed by a thief,
//!   and a root signed only by its own new keys, before the real chain.
//!
//! **A device with A/B slots**: a trial is committed, a failed trial is
//! aborted, and the device keeps running the last good release.
//!
//! Edge cases checked along the way: rollback (replayed manifests, older
//! releases), dropped role keys, a manifest by a key in no root, an expired
//! manifest, a pack below the root's hash floor, a root that lowers the
//! hash suite, a wrong pack name, tampered packs and manifests, truncated
//! and empty files. After every refusal the device's files must be exactly
//! as before (fail closed).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

/// Exit codes (docs/exit-codes.md).
const AUTH_FAILED: i32 = 10;
const ROLLBACK_REFUSED: i32 = 12;
const SIGNATURE_FAILED: i32 = 17;
const MANIFEST_EXPIRED: i32 = 18;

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
    fn run<S: AsRef<str>>(&self, args: &[S]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_strokepack"));
        cmd.args(args.iter().map(AsRef::as_ref))
            .current_dir(self.dir);
        for var in SECRET_VARS {
            cmd.env_remove(var);
        }
        let out = cmd.output().expect("run strokepack");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked"),
            "strokepack panicked on {:?}\n{stderr}",
            args.iter().map(AsRef::as_ref).collect::<Vec<_>>()
        );
        out
    }

    fn ok<S: AsRef<str>>(&self, args: &[S]) -> Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "strokepack {:?} failed with {:?}\n{}",
            args.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn code<S: AsRef<str>>(&self, args: &[S]) -> Option<i32> {
        self.run(args).status.code()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

/// Every file in a device's folder, sorted: compared before and after each
/// refused step.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).expect("read device folder") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let name = p.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
                out.push((name, fs::read(&p).expect("read device file")));
            }
        }
    }
    out.sort();
    out
}

/// The publisher's side of the scenario.
struct Publisher<'a> {
    cli: &'a Cli<'a>,
    s: &'a Scratch,
}

const SCHEMES: [(&str, Option<&str>); 4] = [
    ("classic", Some("--classic")),
    ("hy65", None),
    ("hy87", Some("--ml-dsa-87")),
    ("pure", Some("--pure-ml-dsa-87")),
];

impl Publisher<'_> {
    fn keys(&self, name: &str, flag: Option<&str>) {
        let (sk, pk) = (format!("{name}.sign"), format!("{name}.pub"));
        let mut args = vec!["sign-keygen", sk.as_str(), pk.as_str()];
        args.extend(flag);
        self.cli.ok(&args);
    }

    /// `app<r>.env`, packed encrypted (unsigned, for manifests) and, for
    /// each scheme, signed (for verify-key devices).
    fn release(&self, r: u64, hash: &str) {
        let src = format!("app{r}.env");
        fs::write(self.s.path(&src), format!("RELEASE={r}\n")).unwrap();
        let rel = r.to_string();
        let base = [
            "--encrypt",
            "--key-file",
            "app.key",
            "--release",
            &rel,
            "--hash",
            hash,
        ];
        let out = format!("app{r}.spk");
        let mut args = vec!["pack", src.as_str(), out.as_str()];
        args.extend(base);
        self.cli.ok(&args);
        for (scheme, _) in SCHEMES {
            let out = format!("app{r}-{scheme}.spk");
            let key = format!("{scheme}.sign");
            let mut args = vec!["pack", src.as_str(), out.as_str()];
            args.extend(base);
            args.extend(["--sign-key", key.as_str()]);
            self.cli.ok(&args);
        }
    }

    fn root(
        &self,
        file: &str,
        version: u32,
        keys: [&str; 3],
        role: &str,
        hash: &str,
        signers: &[&str],
    ) {
        let spec = format!(
            "version {version}\nexpires-in {}\nthreshold 2\n\
             root-key {}.pub\nroot-key {}.pub\nroot-key {}.pub\n\
             role app keys {role}.pub prefixes app/\nhash {hash}\n",
            365 * 86_400,
            keys[0],
            keys[1],
            keys[2]
        );
        let spec_file = format!("{file}.spec");
        fs::write(self.s.path(&spec_file), spec).unwrap();
        self.cli.ok(&["root", file, &spec_file]);
        for signer in signers {
            let key = format!("{signer}.sign");
            self.cli
                .ok(&["root-sign", file, file, "--sign-key", &key, "--force"]);
        }
    }

    fn manifest(&self, file: &str, version: u64, pack: &str, signer: &str, expires_in: u64) {
        let entry = format!("app/app.env={pack}");
        let key = format!("{signer}.sign");
        self.cli.ok(&[
            "manifest",
            file,
            &entry,
            "--manifest-version",
            &version.to_string(),
            "--expires-in",
            &expires_in.to_string(),
            "--sign-key",
            &key,
            "--force",
        ]);
    }
}

/// A device that installs through manifests under a trust root.
struct TrustDevice<'a> {
    cli: &'a Cli<'a>,
    s: &'a Scratch,
    name: &'static str,
}

impl TrustDevice<'_> {
    fn dir(&self) -> PathBuf {
        self.s.path(self.name)
    }

    fn file(&self, f: &str) -> String {
        format!("{}/{f}", self.name)
    }

    fn provision(&self, root: &str) {
        fs::create_dir_all(self.dir()).unwrap();
        fs::copy(self.s.path(root), self.dir().join("device.spt")).unwrap();
    }

    fn install_args(&self, manifest: &str, pack: &str, name: &str, at: Option<u64>) -> Vec<String> {
        let mut a: Vec<String> = [
            "unpack",
            pack,
            &self.file("app.env"),
            "--force",
            "--manifest",
            manifest,
            "--name",
            name,
            "--state",
            &self.file("device.state"),
            "--trust",
            &self.file("device.spt"),
            "--key-file",
            "app.key",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        if let Some(t) = at {
            a.extend(["--start-time".to_string(), t.to_string()]);
        }
        a
    }

    fn install(&self, manifest: &str, pack: &str) {
        self.cli
            .ok(&self.install_args(manifest, pack, "app/app.env", None));
    }

    /// The step must be refused with `code` and change nothing.
    fn refused(&self, args: &[String], code: i32, why: &str) {
        let before = snapshot(&self.dir());
        assert_eq!(self.cli.code(args), Some(code), "{}: {why}", self.name);
        assert_eq!(
            snapshot(&self.dir()),
            before,
            "{}: {why} changed the device",
            self.name
        );
    }

    fn install_refused(&self, manifest: &str, pack: &str, code: i32, why: &str) {
        self.refused(
            &self.install_args(manifest, pack, "app/app.env", None),
            code,
            why,
        );
    }

    fn trust(&self, roots: &[&str]) -> Output {
        let mut a = vec!["trust".to_string(), self.file("device.spt")];
        a.extend(roots.iter().map(|r| r.to_string()));
        self.cli.run(&a)
    }

    fn trust_refused(&self, roots: &[&str], why: &str) {
        let before = snapshot(&self.dir());
        let out = self.trust(roots);
        assert!(!out.status.success(), "{}: {why} was accepted", self.name);
        assert_eq!(
            snapshot(&self.dir()),
            before,
            "{}: {why} changed the device",
            self.name
        );
    }

    fn running(&self) -> String {
        fs::read_to_string(self.dir().join("app.env")).unwrap_or_default()
    }

    fn root_version(&self) -> u64 {
        // The trust command logs the version it ends on; given the device's
        // own root, it skips it and changes nothing.
        let own = self.file("device.spt");
        let out = self.trust(&[own.as_str()]);
        assert!(
            out.status.success(),
            "{}: reading the root failed",
            self.name
        );
        let log = String::from_utf8_lossy(&out.stderr);
        let at = log.find("\"root_version\":").expect("root_version in log") + 15;
        log[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap()
    }
}

/// Swaps one stroke glyph for another at byte `at` (or the next stroke):
/// the file stays well-formed strokes, but its content changes.
fn tamper(src: &Path, dst: &Path, at: usize) {
    let mut b = fs::read(src).unwrap();
    let i = (at..b.len())
        .find(|&i| !b[i].is_ascii_whitespace())
        .unwrap();
    let c = b[i];
    b[i] = if c == b'-' { b'|' } else { b'-' };
    fs::write(dst, b).unwrap();
}

#[test]
fn a_mixed_fleet_at_different_stages_updates_and_fails_closed() {
    let s = Scratch::new("fleet-stages");
    let cli = Cli { dir: &s.0 };
    let p = Publisher { cli: &cli, s: &s };

    // ---- Publisher keys: one per scheme, three sets of root keys, one role
    // key per root, and a thief's key that no root lists.
    cli.ok(&["keygen", "app.key"]);
    for (name, flag) in SCHEMES {
        p.keys(name, flag);
    }
    for k in ["a1", "a2", "a3", "role1"] {
        p.keys(k, None);
    }
    for k in ["b1", "b2", "b3", "role2"] {
        p.keys(k, Some("--ml-dsa-87"));
    }
    for k in ["c1", "c2", "c3", "role3", "thief"] {
        p.keys(k, Some("--pure-ml-dsa-87"));
    }
    p.release(1, "sha384");
    p.release(2, "sha384");
    p.release(3, "sha384");
    // Below the SHA-384 floor every device has by default.
    p.release(4, "sha256");

    // ================================================================
    // Part 1: devices that hold one verify key each.
    // ================================================================
    fs::create_dir_all(s.path("vk")).unwrap();
    for (device, _) in SCHEMES {
        let dir = s.path(&format!("vk/{device}"));
        fs::create_dir_all(&dir).unwrap();
        let out = format!("vk/{device}/app.env");
        let key = format!("{device}.pub");
        let unpack = |pack: &str, extra: &[&str]| {
            let mut a = vec![
                "unpack",
                pack,
                out.as_str(),
                "--force",
                "--key-file",
                "app.key",
                "--verify-key",
                key.as_str(),
            ];
            a.extend(extra);
            cli.run(&a)
        };
        // Release 2 in every scheme: only the device's own key's pack works.
        for (signed, _) in SCHEMES {
            let pack = format!("app2-{signed}.spk");
            let want = signed == device;
            let before = snapshot(&dir);
            let got = unpack(&pack, &[]);
            if want {
                assert!(got.status.success(), "{device} must take {signed}");
                assert_eq!(
                    fs::read_to_string(dir.join("app.env")).unwrap(),
                    "RELEASE=2\n"
                );
            } else {
                assert_eq!(
                    got.status.code(),
                    Some(SIGNATURE_FAILED),
                    "{device} took {signed}"
                );
                assert_eq!(
                    snapshot(&dir),
                    before,
                    "{device}: refusing {signed} changed files"
                );
            }
        }
        // The device is on release 2: its own release 1 is a rollback.
        let own1 = format!("app1-{device}.spk");
        let before = snapshot(&dir);
        assert_eq!(
            unpack(&own1, &["--min-release", "2"]).status.code(),
            Some(ROLLBACK_REFUSED)
        );
        assert_eq!(snapshot(&dir), before);
        // A SHA-256 pack, even signed by the device's own key, is below the
        // default SHA-384 floor: refused before any other check.
        let weak = format!("app4-{device}.spk");
        assert_eq!(
            unpack(&weak, &[]).status.code(),
            Some(AUTH_FAILED),
            "{device}: SHA-256"
        );
        assert_eq!(snapshot(&dir), before);
        // An unsigned pack is refused by every device with a verify key.
        assert_eq!(
            unpack("app2.spk", &[]).status.code(),
            Some(SIGNATURE_FAILED)
        );
        // Tampering anywhere in its own pack is refused.
        let own = s.path(&format!("app3-{device}.spk"));
        let len = fs::metadata(&own).unwrap().len() as usize;
        for at in [8, len / 3, len / 2, len - 30] {
            tamper(&own, &s.path("bad.spk"), at);
            let code = unpack("bad.spk", &[]).status.code();
            assert!(
                matches!(code, Some(AUTH_FAILED) | Some(SIGNATURE_FAILED)),
                "{device}: tampered byte {at} gave {code:?}"
            );
            assert_eq!(snapshot(&dir), before);
        }
        // Truncated and empty packs are refused.
        let bytes = fs::read(&own).unwrap();
        fs::write(s.path("short.spk"), &bytes[..bytes.len() / 2]).unwrap();
        fs::write(s.path("empty.spk"), b"").unwrap();
        // Empty: not a pack. Truncated: the signature check (it reads the
        // signature from the end) or the format check refuses it first.
        assert_eq!(unpack("empty.spk", &[]).status.code(), Some(AUTH_FAILED));
        let code = unpack("short.spk", &[]).status.code();
        assert!(
            matches!(code, Some(AUTH_FAILED) | Some(SIGNATURE_FAILED)),
            "{device}: truncated pack gave {code:?}"
        );
        assert_eq!(snapshot(&dir), before);
        // Release 3 in its own scheme installs.
        let own3 = format!("app3-{device}.spk");
        assert!(unpack(&own3, &["--min-release", "2"]).status.success());
        assert_eq!(
            fs::read_to_string(dir.join("app.env")).unwrap(),
            "RELEASE=3\n"
        );
    }

    // ================================================================
    // Part 2: devices on trust roots, at different stages of a rotation.
    // ================================================================
    p.root(
        "r1.spt",
        1,
        ["a1", "a2", "a3"],
        "role1",
        "sha256",
        &["a1", "a2"],
    );
    p.root(
        "r2.spt",
        2,
        ["b1", "b2", "b3"],
        "role2",
        "sha384",
        &["a1", "a2", "b1", "b2"],
    );
    p.root(
        "r3.spt",
        3,
        ["c1", "c2", "c3"],
        "role3",
        "sha384",
        &["b1", "b2", "c1", "c2"],
    );
    // Attacks on the chain.
    p.root(
        "r2-thief.spt",
        2,
        ["b1", "b2", "b3"],
        "role2",
        "sha384",
        &["a1", "b1", "b2"],
    );
    p.root(
        "r2-self.spt",
        2,
        ["b1", "b2", "b3"],
        "role2",
        "sha384",
        &["b1", "b2"],
    );
    p.root(
        "r4-weaker.spt",
        4,
        ["c1", "c2", "c3"],
        "role3",
        "sha256",
        &["c1", "c2"],
    );

    let day = 86_400;
    p.manifest("m1.spm", 1, "app1.spk", "role1", 30 * day);
    p.manifest("m2.spm", 2, "app2.spk", "role2", 30 * day);
    p.manifest("m3.spm", 3, "app3.spk", "role3", 30 * day);
    p.manifest("m2-by-role3.spm", 2, "app2.spk", "role3", 30 * day);
    p.manifest("m4-sha256.spm", 4, "app4.spk", "role3", 30 * day);
    p.manifest("m5-thief.spm", 5, "app3.spk", "thief", 30 * day);
    p.manifest("m6-short-lived.spm", 6, "app3.spk", "role3", 60);
    p.manifest("m7-old-role.spm", 7, "app3.spk", "role1", 30 * day);

    let offline = TrustDevice {
        cli: &cli,
        s: &s,
        name: "t-offline",
    };
    let step = TrustDevice {
        cli: &cli,
        s: &s,
        name: "t-step",
    };
    let new = TrustDevice {
        cli: &cli,
        s: &s,
        name: "t-new",
    };
    let attacked = TrustDevice {
        cli: &cli,
        s: &s,
        name: "t-attacked",
    };

    // Stage 0: three devices on root 1 install release 1; one starts on root 3.
    for d in [&offline, &step, &attacked] {
        d.provision("r1.spt");
        d.install("m1.spm", "app1.spk");
        assert_eq!(d.running(), "RELEASE=1\n");
        assert_eq!(d.root_version(), 1);
    }
    new.provision("r3.spt");

    // Under root 1, newer manifests by keys root 1 doesn't list are refused.
    offline.install_refused("m2.spm", "app2.spk", SIGNATURE_FAILED, "role2 under root 1");
    offline.install_refused("m3.spm", "app3.spk", SIGNATURE_FAILED, "role3 under root 1");

    // Stage 1: `t-step` follows root 2 and installs release 2.
    assert!(step.trust(&["r2.spt"]).status.success());
    assert_eq!(step.root_version(), 2);
    step.install("m2.spm", "app2.spk");
    assert_eq!(step.running(), "RELEASE=2\n");
    // The role key root 2 dropped can't sign any more, even a newer version.
    step.install_refused(
        "m7-old-role.spm",
        "app3.spk",
        SIGNATURE_FAILED,
        "dropped role1",
    );
    // Replaying release 1's manifest is refused (its signer, role1, is no
    // longer trusted, and it is older).
    step.install_refused("m1.spm", "app1.spk", SIGNATURE_FAILED, "replayed m1");

    // Stage 2: root 3 is published. `t-step` moves on; `t-new` was born there.
    assert!(step.trust(&["r3.spt"]).status.success());
    for d in [&step, &new] {
        assert_eq!(d.root_version(), 3, "{}", d.name);
        d.install("m3.spm", "app3.spk");
        assert_eq!(d.running(), "RELEASE=3\n");
        // Older roots in a chain are skipped and change nothing.
        let before = fs::read(d.dir().join("device.spt")).unwrap();
        assert!(d.trust(&["r1.spt", "r2.spt"]).status.success());
        assert_eq!(fs::read(d.dir().join("device.spt")).unwrap(), before);
        // Rollback by the trusted role key: refused.
        d.install_refused(
            "m2-by-role3.spm",
            "app2.spk",
            ROLLBACK_REFUSED,
            "older version",
        );
        // The role key root 3 dropped: refused.
        d.install_refused("m2.spm", "app2.spk", SIGNATURE_FAILED, "dropped role2");
        // A pack below the root's SHA-384 floor: refused.
        d.install_refused(
            "m4-sha256.spm",
            "app4.spk",
            AUTH_FAILED,
            "SHA-256 under SHA-384",
        );
        // A key in no root: refused.
        d.install_refused(
            "m5-thief.spm",
            "app3.spk",
            SIGNATURE_FAILED,
            "thief manifest",
        );
        // A root that lowers the hash suite: refused.
        d.trust_refused(&["r4-weaker.spt"], "a root lowering the suite");
        // A wrong pack name: refused.
        let wrong = d.install_args("m3.spm", "app3.spk", "app/other.env", None);
        d.refused(&wrong, SIGNATURE_FAILED, "a name the manifest doesn't list");
        // The right manifest with another pack: refused.
        d.install_refused("m3.spm", "app2.spk", SIGNATURE_FAILED, "mix and match");
        // A manifest that has expired by the device's time: refused.
        let late = d.install_args(
            "m6-short-lived.spm",
            "app3.spk",
            "app/app.env",
            Some(now() + 3600),
        );
        d.refused(&late, MANIFEST_EXPIRED, "an expired manifest");
        // Tampered and truncated manifests: refused.
        let m3 = s.path("m3.spm");
        let len = fs::metadata(&m3).unwrap().len() as usize;
        for at in [8, len / 2, len - 30] {
            tamper(&m3, &s.path("m3-bad.spm"), at);
            let args = d.install_args("m3-bad.spm", "app3.spk", "app/app.env", None);
            let before = snapshot(&d.dir());
            let code = d.cli.code(&args);
            assert!(
                matches!(code, Some(AUTH_FAILED) | Some(SIGNATURE_FAILED)),
                "{}: tampered manifest byte {at} gave {code:?}",
                d.name
            );
            assert_eq!(snapshot(&d.dir()), before);
        }
        let bytes = fs::read(&m3).unwrap();
        fs::write(s.path("m3-short.spm"), &bytes[..bytes.len() / 2]).unwrap();
        let short = d.install_args("m3-short.spm", "app3.spk", "app/app.env", None);
        let before = snapshot(&d.dir());
        let code = d.cli.code(&short);
        assert!(
            matches!(code, Some(AUTH_FAILED) | Some(SIGNATURE_FAILED)),
            "{}: truncated manifest gave {code:?}",
            d.name
        );
        assert_eq!(snapshot(&d.dir()), before);
        assert_eq!(d.running(), "RELEASE=3\n");
    }

    // Stage 3: `t-attacked` is offered bad chains first; none changes it.
    attacked.trust_refused(&["r3.spt"], "a chain with a gap");
    attacked.trust_refused(&["r2-thief.spt"], "a root a thief signed");
    attacked.trust_refused(&["r2-self.spt"], "a root only its new keys signed");
    attacked.trust_refused(
        &["r2-thief.spt", "r3.spt"],
        "a chain through the thief's root",
    );
    attacked.trust_refused(
        &["r2.spt", "r4-weaker.spt"],
        "a chain ending in a weaker root",
    );
    assert_eq!(attacked.root_version(), 1);
    // Then the real chain, in one step.
    assert!(attacked.trust(&["r2.spt", "r3.spt"]).status.success());
    assert_eq!(attacked.root_version(), 3);
    attacked.install("m3.spm", "app3.spk");

    // Stage 4: `t-offline` comes back after the whole rollout and catches up
    // from root 1 to root 3 in one step, skipping release 2.
    assert_eq!(offline.running(), "RELEASE=1\n");
    assert!(offline.trust(&["r2.spt", "r3.spt"]).status.success());
    assert_eq!(offline.root_version(), 3);
    offline.install("m3.spm", "app3.spk");
    offline.install_refused(
        "m2-by-role3.spm",
        "app2.spk",
        ROLLBACK_REFUSED,
        "older version",
    );

    // Every trust device ends on root 3 and release 3.
    for d in [&offline, &step, &new, &attacked] {
        assert_eq!(
            (d.root_version(), d.running().as_str()),
            (3, "RELEASE=3\n"),
            "{}",
            d.name
        );
    }
}

#[test]
fn an_ab_device_commits_good_trials_and_aborts_bad_ones() {
    let s = Scratch::new("fleet-stages-ab");
    let cli = Cli { dir: &s.0 };
    let p = Publisher { cli: &cli, s: &s };
    cli.ok(&["keygen", "app.key"]);
    for (name, flag) in SCHEMES {
        p.keys(name, flag);
    }
    for r in 1..=3 {
        p.release(r, "sha384");
        p.manifest(
            &format!("m{r}.spm"),
            r,
            &format!("app{r}.spk"),
            "pure",
            3600,
        );
    }
    let install = |r: u64| -> Vec<String> {
        [
            "slot-install",
            &format!("app{r}.spk"),
            "--slots",
            "slots",
            "--manifest",
            &format!("m{r}.spm"),
            "--name",
            "app/app.env",
            "--state",
            "device.state",
            "--verify-key",
            "pure.pub",
            "--key-file",
            "app.key",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect()
    };
    let slot = |cmd: &str| -> Vec<String> {
        let mut a = vec![cmd.to_string()];
        if cmd == "slot-start" {
            a.push("-".into());
        }
        a.extend(["--slots", "slots", "--key-file", "app.key"].map(String::from));
        a
    };
    let status = || String::from_utf8(cli.ok(&slot("slot-status")).stdout).unwrap();
    let started = || String::from_utf8(cli.ok(&slot("slot-start")).stdout).unwrap();

    // Release 1: trial, start, commit.
    cli.ok(&install(1));
    assert_eq!(started(), "RELEASE=1\n");
    cli.ok(&slot("slot-commit"));
    // Release 2: trial starts, its health check fails, the agent aborts.
    cli.ok(&install(2));
    assert_eq!(started(), "RELEASE=2\n");
    cli.ok(&slot("slot-abort"));
    assert_eq!(started(), "RELEASE=1\n", "back on the last good release");
    assert!(status().contains("\"trial\":null"));
    // Release 1 is older than the manifest the device has seen: refused.
    let before = snapshot(&s.path("slots"));
    assert_eq!(cli.code(&install(1)), Some(ROLLBACK_REFUSED));
    assert_eq!(snapshot(&s.path("slots")), before);
    // Release 2 again (same manifest version, not older) may be retried as
    // a new trial; it fails again and is aborted again.
    cli.ok(&install(2));
    assert_eq!(started(), "RELEASE=2\n");
    cli.ok(&slot("slot-abort"));
    assert_eq!(started(), "RELEASE=1\n");
    let before = snapshot(&s.path("slots"));
    // A pack signed for another scheme's manifest: a hybrid manifest is
    // refused by this pure device.
    p.manifest("m3-hy87.spm", 3, "app3.spk", "hy87", 3600);
    let mut hy = install(3);
    hy[5] = "m3-hy87.spm".into();
    assert_eq!(cli.code(&hy), Some(SIGNATURE_FAILED));
    assert_eq!(snapshot(&s.path("slots")), before);
    // Release 3: trial, start, commit.
    cli.ok(&install(3));
    assert_eq!(started(), "RELEASE=3\n");
    cli.ok(&slot("slot-commit"));
    assert_eq!(started(), "RELEASE=3\n");
    // Committing or aborting with no trial is refused.
    assert_eq!(cli.code(&slot("slot-commit")), Some(AUTH_FAILED));
    assert_eq!(cli.code(&slot("slot-abort")), Some(AUTH_FAILED));
}
