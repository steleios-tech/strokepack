//! The CLI never falters: every command, fed missing, empty, malformed,
//! oversized and wrong-kind inputs, and hundreds of random command lines,
//! must
//!
//! * never panic or crash (no "panicked", no abnormal exit),
//! * exit only with a documented code (docs/exit-codes.md),
//! * write only structured JSON log lines to stderr (plus the usage text
//!   after a usage error),
//! * write nothing at all on a usage error (exit 2),
//! * leave no output file behind when it refuses an input, and
//! * leave every file that already existed byte-for-byte unchanged when
//!   it refuses (fail closed).
//!
//! Every command the usage text lists is also run once with good inputs,
//! and the test fails if a command is added that it doesn't know.
//!
//! The random inputs come from a fixed-seed generator, so a failure is
//! reproducible: the failing command line is printed.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

/// Every exit code docs/exit-codes.md documents.
const DOCUMENTED: [i32; 12] = [0, 1, 2, 10, 11, 12, 13, 14, 15, 17, 18, 19];
const USAGE: i32 = 2;

const SECRET_VARS: [&str; 6] = [
    "STROKEPACK_KEY_FILE",
    "STROKEPACK_PASSPHRASE",
    "STROKEPACK_SIGN_KEY",
    "STROKEPACK_VERIFY_KEY",
    "STROKEPACK_PROFILE",
    "STROKEPACK_DEVICE_KEY",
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

/// xorshift64*: small, fixed-seed, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

/// All file names under `dir`, recursively.
fn listing(dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p.clone());
                }
                out.insert(p);
            }
        }
    }
    out
}

/// Every command, in the order the usage text lists them.
const COMMANDS: [&str; 17] = [
    "pack",
    "unpack",
    "bench",
    "convert",
    "keygen",
    "sign-keygen",
    "manifest",
    "root",
    "root-sign",
    "trust",
    "slot-install",
    "slot-start",
    "slot-commit",
    "slot-abort",
    "slot-status",
    "slot-verify",
    "seal",
];

/// Path and bytes of every file under `dir`.
fn contents(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    listing(dir)
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| {
            let b = fs::read(&p).unwrap_or_default();
            (p, b)
        })
        .collect()
}

struct Cli<'a> {
    dir: &'a Path,
    runs: std::cell::Cell<usize>,
    /// Files that a refused command must not change.
    guard: std::cell::RefCell<Vec<(PathBuf, Vec<u8>)>>,
}

impl<'a> Cli<'a> {
    fn new(dir: &'a Path) -> Self {
        Cli {
            dir,
            runs: 0.into(),
            guard: Vec::new().into(),
        }
    }

    /// Takes a fresh copy of the files a refusal must leave alone.
    fn protect(&self) {
        *self.guard.borrow_mut() = contents(self.dir);
    }
}

impl Cli<'_> {
    /// Runs one command line and checks the rules every run must keep.
    fn check(&self, args: &[String], env: &[(&str, &str)]) -> Output {
        self.runs.set(self.runs.get() + 1);
        let before = listing(self.dir);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_strokepack"));
        cmd.args(args).current_dir(self.dir);
        for var in SECRET_VARS {
            cmd.env_remove(var);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run strokepack");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let code = out.status.code();
        assert!(
            code.is_some_and(|c| DOCUMENTED.contains(&c)),
            "undocumented exit {code:?} (crash?) for {args:?} {env:?}\n{stderr}"
        );
        assert!(
            !stderr.contains("panicked") && !stderr.contains("RUST_BACKTRACE"),
            "panic for {args:?}\n{stderr}"
        );
        let mut usage_text = false;
        for line in stderr.lines() {
            let json = line.starts_with("{\"time\":\"")
                && line.ends_with('}')
                && line.contains("\"level\":");
            // After a usage error the usage text follows the JSON line.
            usage_text |= code == Some(USAGE) && line.starts_with("usage: ");
            assert!(
                json || (usage_text
                    && (line.starts_with("usage: ") || line.starts_with("       "))),
                "not a structured log line for {args:?}: {line}"
            );
        }
        if code == Some(USAGE) {
            assert_eq!(
                listing(self.dir),
                before,
                "a usage error wrote files: {args:?}"
            );
        }
        if out.status.success() {
            self.protect();
        } else {
            for (path, bytes) in self.guard.borrow().iter() {
                let now = fs::read(path).ok();
                assert!(
                    now.as_deref() == Some(bytes.as_slice()),
                    "refused {args:?} changed or removed {}",
                    path.display()
                );
            }
        }
        out
    }

    fn ok(&self, args: &[&str]) {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let out = self.check(&a, &[]);
        assert!(
            out.status.success(),
            "setup step {args:?} failed\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Valid files of every kind, made with the binary itself.
fn fixtures(cli: &Cli, s: &Scratch) {
    cli.ok(&["keygen", "app.key"]);
    cli.ok(&["sign-keygen", "hy65.sign", "hy65.pub"]);
    cli.ok(&["sign-keygen", "hy87.sign", "hy87.pub", "--ml-dsa-87"]);
    cli.ok(&["sign-keygen", "pure.sign", "pure.pub", "--pure-ml-dsa-87"]);
    cli.ok(&["sign-keygen", "classic.sign", "classic.pub", "--classic"]);
    fs::write(s.path("app.env"), "MODE=1\n".repeat(50)).unwrap();
    cli.ok(&[
        "pack",
        "app.env",
        "app.spk",
        "--encrypt",
        "--key-file",
        "app.key",
        "--release",
        "3",
        "--sign-key",
        "pure.sign",
    ]);
    cli.ok(&["pack", "app.env", "plain.spk"]);
    cli.ok(&[
        "manifest",
        "m.spm",
        "app/app.env=app.spk",
        "--manifest-version",
        "1",
        "--expires-in",
        "3600",
        "--sign-key",
        "pure.sign",
    ]);
    fs::write(
        s.path("root.spec"),
        "version 1\nexpires-in 86400\nthreshold 1\nroot-key hy87.pub\n\
         role app keys pure.pub prefixes app/\nhash sha384\n",
    )
    .unwrap();
    cli.ok(&["root", "root.spt", "root.spec"]);
    cli.ok(&[
        "root-sign",
        "root.spt",
        "root.spt",
        "--sign-key",
        "hy87.sign",
        "--force",
    ]);
}

/// Bad inputs that stand in for any file argument.
fn bad_files(s: &Scratch, rng: &mut Rng) -> Vec<String> {
    let mut names = vec![];
    let mut put = |name: &str, bytes: &[u8]| {
        fs::write(s.path(name), bytes).unwrap();
        names.push(name.to_string());
    };
    put("bad-empty", b"");
    put("bad-newline", b"\n");
    put("bad-random-small", &rng.bytes(7));
    put("bad-random", &rng.bytes(4096));
    put("bad-nul", &[0u8; 512]);
    put("bad-ff", &[0xffu8; 512]);
    put("bad-utf8-bom", b"\xef\xbb\xbfstrokepack verify-key v1\n");
    put("bad-header-only", b"strokepack pq-verify-key v1\n");
    put("bad-key-oversized", &vec![b'a'; 8193]);
    put("bad-hex-63", &[b'a'; 63]);
    let strokes = |rng: &mut Rng, n: usize| -> Vec<u8> {
        let glyphs = b"-|\\/ \n";
        (0..n).map(|_| glyphs[rng.below(glyphs.len())]).collect()
    };
    put("bad-strokes", &strokes(rng, 3000));
    // Valid files cut short or with one byte changed.
    for src in ["app.spk", "m.spm", "root.spt", "pure.pub", "hy65.sign"] {
        let b = fs::read(s.path(src)).unwrap();
        put(&format!("cut-{src}"), &b[..b.len() / 2]);
        let mut flipped = b.clone();
        let i = rng.below(flipped.len());
        flipped[i] ^= 0x20;
        put(&format!("flip-{src}"), &flipped);
    }
    names.push("missing-file".into());
    fs::create_dir_all(s.path("a-folder")).unwrap();
    names.push("a-folder".into());
    // Valid files of the wrong kind.
    names.extend(
        [
            "app.spk",
            "m.spm",
            "root.spt",
            "app.key",
            "pure.pub",
            "pure.sign",
            "app.env",
        ]
        .map(String::from),
    );
    names
}

/// A name the inputs treat as missing: removed again if a command made it.
fn keep_missing(s: &Scratch, cli: &Cli) {
    let p = s.path("missing-file");
    if p.is_dir() {
        let _ = fs::remove_dir_all(&p);
    } else {
        let _ = fs::remove_file(&p);
    }
    cli.protect();
}

/// Command templates: `{in}` is replaced by each bad input in turn, other
/// arguments are valid fixtures. Output paths are fresh each run.
const TEMPLATES: &[&str] = &[
    "unpack {in} OUT --key-file app.key --verify-key pure.pub",
    "unpack app.spk OUT --key-file {in} --verify-key pure.pub",
    "unpack app.spk OUT --key-file app.key --verify-key {in}",
    "unpack {in} OUT --manifest m.spm --name app/app.env --state OUT.state --trust root.spt --key-file app.key",
    "unpack app.spk OUT --manifest {in} --name app/app.env --state OUT.state --trust root.spt --key-file app.key",
    "unpack app.spk OUT --manifest m.spm --name app/app.env --state OUT.state --trust {in} --key-file app.key",
    "unpack app.spk OUT --manifest m.spm --name app/app.env --state {in} --verify-key pure.pub --key-file app.key",
    "unpack app.spk OUT --base {in} --key-file app.key --verify-key pure.pub",
    "pack {in} OUT --encrypt --key-file app.key",
    "pack app.env OUT --encrypt --key-file {in}",
    "pack app.env OUT --sign-key {in}",
    "pack app.env OUT --base {in} --key-file app.key --encrypt",
    "convert {in} OUT",
    "bench {in}",
    "manifest OUT app/x={in} --manifest-version 1 --expires-in 60 --sign-key pure.sign",
    "manifest OUT app/x=app.spk --manifest-version 1 --expires-in 60 --sign-key {in}",
    "root OUT {in}",
    "root-sign {in} OUT --sign-key hy87.sign",
    "root-sign root.spt OUT --sign-key {in}",
    "trust {in} root.spt",
    "trust root.spt {in}",
    "slot-install {in} --slots OUTD --manifest m.spm --name app/app.env --state OUT.state --verify-key pure.pub --key-file app.key",
    "slot-install app.spk --slots OUTD --manifest {in} --name app/app.env --state OUT.state --verify-key pure.pub --key-file app.key",
    "slot-status --slots {in} --key-file app.key",
    "slot-start - --slots {in} --key-file app.key",
    "slot-verify --slots OUTD --key-file {in}",
    "seal --slots OUTD --state {in} --key-file app.key --device-key app.key",
    "seal --slots OUTD --state OUT.state --key-file app.key --device-key {in}",
    "slot-install app.spk --slots OUTD --manifest m.spm --name app/app.env --state OUT.state --verify-key {in} --key-file app.key",
    "slot-install app.spk --slots OUTD --manifest m.spm --name app/app.env --state OUT.state --trust {in} --key-file app.key",
    "slot-install app.spk --slots OUTD --manifest m.spm --name app/app.env --state OUT.state --verify-key pure.pub --key-file {in}",
    "slot-commit --slots {in} --key-file app.key",
    "slot-commit --slots OUTD --key-file {in}",
    "slot-abort --slots {in} --key-file app.key",
    "slot-abort --slots OUTD --key-file {in}",
    "slot-status --slots OUTD --key-file {in}",
    "slot-verify --slots {in} --key-file app.key",
    "seal --device-key {in} --state OUT.state",
    "seal --device-key app.key --state {in}",
    "keygen {in}",
    "sign-keygen {in} OUT",
    "sign-keygen OUT {in} --pure-ml-dsa-87",
];

#[test]
fn every_command_refuses_bad_inputs_without_faltering() {
    let s = Scratch::new("cli-robust");
    let cli = Cli::new(&s.0);
    fixtures(&cli, &s);
    let mut rng = Rng(0x5eed_2026_1214_0001);
    let bad = bad_files(&s, &mut rng);
    cli.protect();
    let mut n = 0usize;
    for template in TEMPLATES {
        for input in &bad {
            n += 1;
            let out_name = format!("out-{n}");
            let args: Vec<String> = template
                .split(' ')
                .map(|t| match t {
                    "{in}" => input.clone(),
                    "OUT" => out_name.clone(),
                    "OUT.state" => format!("{out_name}.state"),
                    "OUTD" => format!("{out_name}-slots"),
                    other => other.to_string(),
                })
                .collect();
            let out = cli.check(&args, &[]);
            // A refused unpack, pack, convert, manifest or root leaves no
            // output behind.
            if !out.status.success() {
                assert!(
                    !s.path(&out_name).exists(),
                    "refused {args:?} left its output behind"
                );
            }
            keep_missing(&s, &cli);
        }
    }
    // Every command was fed bad inputs.
    for c in COMMANDS {
        assert!(
            TEMPLATES.iter().any(|t| t.split(' ').next() == Some(c)),
            "{c} not swept"
        );
    }
    assert!(cli.runs.get() > 1000, "{} runs", cli.runs.get());
}

#[test]
fn usage_errors_are_exit_2_and_touch_nothing() {
    let s = Scratch::new("cli-usage");
    let cli = Cli::new(&s.0);
    fixtures(&cli, &s);
    let long = "x".repeat(30_000); // Windows caps a command line at 32 KiB
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec![""],
        vec!["nonsense"],
        vec!["--help-me"],
        vec!["pack"],
        vec!["pack", "app.env"],
        vec!["pack", "app.env", "o1", "o2"],
        vec!["unpack", "app.spk"],
        vec!["unpack", "app.spk", "o", "--key-file"],
        vec![
            "unpack",
            "app.spk",
            "o",
            "--key-file",
            "a",
            "--key-file",
            "b",
        ],
        vec!["unpack", "app.spk", "o", "--release", "1"],
        vec!["unpack", "app.spk", "o", "--min-release", "-1"],
        vec!["unpack", "app.spk", "o", "--min-release", "x"],
        vec![
            "unpack",
            "app.spk",
            "o",
            "--min-release",
            "99999999999999999999999",
        ],
        vec!["unpack", "app.spk", "o", "--min-hash", "md5"],
        vec!["unpack", "app.spk", "o", "--start-time", "yesterday"],
        vec!["unpack", "app.spk", "o", "--manifest", "m.spm"],
        vec![
            "unpack",
            "app.spk",
            "o",
            "--verify-key",
            "pure.pub",
            "--trust",
            "root.spt",
        ],
        vec!["pack", "app.env", "o", "--hash", "sha1"],
        vec![
            "pack",
            "app.env",
            "o",
            "--release",
            "0",
            "--encrypt",
            "--key-file",
            "app.key",
        ],
        vec!["pack", "app.env", "o", "--min-release", "1"],
        vec!["keygen"],
        vec!["keygen", "a", "b"],
        vec!["keygen", "k", "--encrypt"],
        vec!["sign-keygen", "a"],
        vec!["sign-keygen", "a", "b", "--classic", "--pure-ml-dsa-87"],
        vec!["sign-keygen", "a", "b", "--ml-dsa-87", "--pure-ml-dsa-87"],
        vec!["sign-keygen", "a", "b", "--pure-ml-dsa-65"],
        vec!["pack", "app.env", "o", "--pure-ml-dsa-87"],
        vec!["manifest"],
        vec!["manifest", "o"],
        vec!["manifest", "o", "app=app.spk"],
        vec![
            "manifest",
            "o",
            "app=app.spk",
            "--manifest-version",
            "0",
            "--expires-in",
            "60",
        ],
        vec![
            "manifest",
            "o",
            "noequals",
            "--manifest-version",
            "1",
            "--expires-in",
            "60",
        ],
        vec![
            "manifest",
            "o",
            "../x=app.spk",
            "--manifest-version",
            "1",
            "--expires-in",
            "60",
        ],
        vec!["trust"],
        vec!["trust", "root.spt"],
        vec!["root", "o"],
        vec!["slot-install"],
        vec!["slot-commit", "extra"],
        vec!["seal", "extra"],
        vec!["unpack", long.as_str(), "o"],
        vec!["pack", "app.env", "o", "--hash", long.as_str()],
        vec!["unpack", "app.spk", "o", "--profile", "production"],
        vec![
            "unpack",
            "app.spk",
            "o",
            "--profile",
            "hardware",
            "--counter",
            "c",
        ],
    ];
    for c in &cases {
        let args: Vec<String> = c.iter().map(|s| s.to_string()).collect();
        let out = cli.check(&args, &[]);
        let code = out.status.code();
        // Most are usage errors; a few are only knowable after reading a
        // file. None may succeed.
        assert!(code != Some(0), "{c:?} succeeded");
    }
    // Environment: where device binding applies (a manifest unpack), an
    // invalid profile fails closed and an empty one counts as unset.
    let unpack = |out: &str| -> Vec<String> {
        [
            "unpack",
            "app.spk",
            out,
            "--manifest",
            "m.spm",
            "--name",
            "app/app.env",
            "--state",
            "env.state",
            "--key-file",
            "app.key",
            "--verify-key",
            "pure.pub",
        ]
        .map(String::from)
        .to_vec()
    };
    cli.protect();
    let out = cli.check(&unpack("o-env"), &[("STROKEPACK_PROFILE", "superstrong")]);
    assert_eq!(
        out.status.code(),
        Some(11),
        "invalid profile must fail closed"
    );
    assert!(!s.path("o-env").exists() && !s.path("env.state").exists());
    let out = cli.check(&unpack("o-env"), &[("STROKEPACK_PROFILE", "hardware")]);
    assert!(
        !out.status.success(),
        "hardware profile without a hardware key"
    );
    assert!(!s.path("o-env").exists());
    let out = cli.check(&unpack("o-env"), &[("STROKEPACK_PROFILE", "")]);
    assert!(out.status.success(), "an empty profile is unset");
    // A key file named in the environment that doesn't exist.
    let args: Vec<String> = ["unpack", "app.spk", "o-env2", "--verify-key", "pure.pub"]
        .map(String::from)
        .to_vec();
    let out = cli.check(&args, &[("STROKEPACK_KEY_FILE", "no-such-key")]);
    assert!(!out.status.success());
    assert!(!s.path("o-env2").exists());
}

#[test]
fn random_command_lines_never_falter() {
    let s = Scratch::new("cli-random");
    let cli = Cli::new(&s.0);
    fixtures(&cli, &s);
    let mut rng = Rng(0x5eed_2026_1214_0002);
    let _ = bad_files(&s, &mut rng);
    cli.protect();
    let mut commands = COMMANDS.to_vec();
    commands.push("bogus");
    let options = [
        "--encrypt",
        "--no-compress",
        "--force",
        "--packed",
        "--merkle",
        "--classic",
        "--ml-dsa-87",
        "--pure-ml-dsa-87",
        "--key-file",
        "--sign-key",
        "--verify-key",
        "--trust",
        "--manifest",
        "--name",
        "--state",
        "--slots",
        "--release",
        "--min-release",
        "--hash",
        "--min-hash",
        "--manifest-version",
        "--min-manifest-version",
        "--expires-in",
        "--start-time",
        "--base",
        "--attempts",
        "--profile",
        "--counter",
        "--device-key",
        "-",
        "--unknown",
    ];
    let values = [
        "app.spk",
        "plain.spk",
        "m.spm",
        "root.spt",
        "app.key",
        "pure.pub",
        "pure.sign",
        "hy87.pub",
        "hy65.sign",
        "app.env",
        "bad-random",
        "bad-empty",
        "cut-app.spk",
        "flip-m.spm",
        "missing-file",
        "a-folder",
        "app/app.env",
        "0",
        "1",
        "3",
        "-5",
        "18446744073709551616",
        "sha256",
        "sha384",
        "sha512",
        "dev",
        "keyfile",
        "hardware",
        "2027-01-01",
        "",
        " ",
        "x=app.spk",
        "app/app.env=app.spk",
    ];
    for i in 0..400 {
        let mut args = vec![rng.pick(&commands).to_string()];
        let len = rng.below(8);
        for _ in 0..len {
            let tok = match rng.below(3) {
                0 => rng.pick(&options),
                _ => rng.pick(&values),
            };
            args.push(tok.to_string());
        }
        // Outputs go to fresh names so runs don't interfere.
        let fresh = format!("rnd-{i}");
        if rng.below(2) == 0 {
            args.push(fresh);
        }
        cli.check(&args, &[]);
        keep_missing(&s, &cli);
    }
    assert!(cli.runs.get() >= 400);
}

#[test]
fn every_command_succeeds_with_good_inputs_and_none_is_missed() {
    let s = Scratch::new("cli-every");
    let cli = Cli::new(&s.0);

    // The usage text names every command. Each of its words is either a
    // command this test knows, or the CLI refuses it as unknown, so a new
    // command can't be added without this test running it.
    let out = cli.check(&[], &[]);
    let usage = String::from_utf8_lossy(&out.stderr).into_owned();
    let words: BTreeSet<&str> = usage
        .split(|c: char| !(c.is_ascii_lowercase() || c == '-'))
        .filter(|w| w.len() > 1 && !w.starts_with('-') && !w.ends_with('-'))
        .collect();
    let known: BTreeSet<String> = COMMANDS.iter().map(|c| c.to_string()).collect();
    for c in COMMANDS {
        assert!(words.contains(c), "usage text doesn't list {c}");
    }
    for w in words.iter().filter(|w| !known.contains(**w)) {
        let out = cli.check(&[w.to_string()], &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(&format!("unknown command {w}\"")),
            "{w} is in the usage text and is a command this test doesn't run"
        );
    }

    let mut ran = BTreeSet::new();
    let mut ok = |args: &[&str]| {
        cli.ok(args);
        ran.insert(args[0].to_string());
    };
    fs::write(s.path("app.env"), "MODE=1\n".repeat(50)).unwrap();
    fs::write(s.path("app2.env"), "MODE=2\n".repeat(50)).unwrap();
    ok(&["keygen", "app.key"]);
    ok(&["keygen", "device.key"]);
    ok(&["sign-keygen", "hy87.sign", "hy87.pub", "--ml-dsa-87"]);
    ok(&["sign-keygen", "pure.sign", "pure.pub", "--pure-ml-dsa-87"]);
    ok(&["sign-keygen", "pure2.sign", "pure2.pub", "--pure-ml-dsa-87"]);
    ok(&[
        "bench",
        "app.env",
        "--encrypt",
        "--packed",
        "--key-file",
        "app.key",
    ]);
    let signed = [
        "--encrypt",
        "--key-file",
        "app.key",
        "--sign-key",
        "pure.sign",
    ];
    let pack = |src: &'static str, out: &'static str, release: &'static str| {
        let mut a = vec!["pack", src, out, "--release", release];
        a.extend(signed);
        a
    };
    ok(&pack("app.env", "app1.spk", "1"));
    ok(&pack("app2.env", "app2.spk", "2"));
    ok(&["convert", "app1.spk", "app1.packed.spk", "--packed"]);
    ok(&[
        "unpack",
        "app1.packed.spk",
        "out1.env",
        "--key-file",
        "app.key",
        "--verify-key",
        "pure.pub",
    ]);
    assert_eq!(
        fs::read(s.path("out1.env")).unwrap(),
        fs::read(s.path("app.env")).unwrap()
    );
    for (m, v, p) in [("m1.spm", "1", "app1.spk"), ("m2.spm", "2", "app2.spk")] {
        let entry = format!("app/app.env={p}");
        ok(&[
            "manifest",
            m,
            &entry,
            "--manifest-version",
            v,
            "--expires-in",
            "3600",
            "--sign-key",
            "pure.sign",
        ]);
    }
    for (spec, v, key) in [("r1.spec", 1, "hy87.pub"), ("r2.spec", 2, "pure2.pub")] {
        fs::write(
            s.path(spec),
            format!(
                "version {v}\nexpires-in 86400\nthreshold 1\nroot-key {key}\n\
                 role app keys pure.pub prefixes app/\nhash sha384\n"
            ),
        )
        .unwrap();
    }
    ok(&["root", "r1.spt", "r1.spec"]);
    ok(&[
        "root-sign",
        "r1.spt",
        "r1.spt",
        "--sign-key",
        "hy87.sign",
        "--force",
    ]);
    ok(&["root", "r2.spt", "r2.spec"]);
    ok(&[
        "root-sign",
        "r2.spt",
        "r2.spt",
        "--sign-key",
        "hy87.sign",
        "--force",
    ]);
    ok(&[
        "root-sign",
        "r2.spt",
        "r2.spt",
        "--sign-key",
        "pure2.sign",
        "--force",
    ]);
    fs::copy(s.path("r1.spt"), s.path("device.spt")).unwrap();
    ok(&["trust", "device.spt", "r2.spt"]);
    assert_eq!(
        fs::read(s.path("device.spt")).unwrap(),
        fs::read(s.path("r2.spt")).unwrap()
    );
    ok(&[
        "seal",
        "--device-key",
        "device.key",
        "--state",
        "device.state",
    ]);
    let bound = ["--device-key", "device.key"];
    let install = |m: &'static str, p: &'static str| {
        let mut a = vec![
            "slot-install",
            p,
            "--slots",
            "slots",
            "--manifest",
            m,
            "--name",
            "app/app.env",
            "--state",
            "device.state",
            "--trust",
            "device.spt",
            "--key-file",
            "app.key",
        ];
        a.extend(bound);
        a
    };
    let slot = |cmd: &'static str| {
        let mut a = vec![cmd];
        if cmd == "slot-start" {
            a.push("-");
        }
        a.extend(["--slots", "slots", "--key-file", "app.key"]);
        a.extend(bound);
        a
    };
    ok(&install("m1.spm", "app1.spk"));
    ok(&slot("slot-start"));
    ok(&slot("slot-commit"));
    ok(&install("m2.spm", "app2.spk"));
    ok(&slot("slot-start"));
    ok(&slot("slot-abort"));
    ok(&slot("slot-status"));
    ok(&slot("slot-verify"));
    ok(&[
        "unpack",
        "app1.spk",
        "out-m.env",
        "--manifest",
        "m1.spm",
        "--name",
        "app/app.env",
        "--state",
        "device2.state",
        "--trust",
        "device.spt",
        "--key-file",
        "app.key",
    ]);
    assert_eq!(ran, known, "a command was not run with good inputs");
}

#[test]
fn commands_and_options_are_case_sensitive() {
    // A mistyped command or option is refused, never guessed: PACK,
    // Pack or --Key-File must not quietly act like pack or --key-file.
    let s = Scratch::new("cli-case");
    let cli = Cli::new(&s.0);
    fs::write(s.path("app.env"), "MODE=1\n").unwrap();
    cli.ok(&["keygen", "app.key"]);
    cli.protect();
    let variants = |w: &str| -> Vec<String> {
        let mut first_upper = w.to_string();
        if let Some(i) = w.find(|c: char| c.is_ascii_lowercase()) {
            first_upper.replace_range(i..=i, &w[i..=i].to_ascii_uppercase());
        }
        vec![w.to_ascii_uppercase(), first_upper]
    };
    for c in COMMANDS {
        for v in variants(c) {
            let out = cli.check(&[v.clone(), "app.env".into(), "o".into()], &[]);
            assert_eq!(out.status.code(), Some(USAGE), "{v} was not refused");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("unknown command"),
                "{v}"
            );
        }
    }
    for opt in [
        "--encrypt",
        "--key-file",
        "--force",
        "--hash",
        "--sign-key",
        "--release",
    ] {
        for v in variants(opt) {
            let args: Vec<String> = ["pack", "app.env", "o", &v, "app.key"]
                .map(String::from)
                .to_vec();
            let out = cli.check(&args, &[]);
            assert_eq!(out.status.code(), Some(USAGE), "{v} was not refused");
        }
    }
    // Option values are exact too.
    for v in ["SHA384", "Sha384"] {
        let args: Vec<String> = ["pack", "app.env", "o", "--hash", v]
            .map(String::from)
            .to_vec();
        assert_eq!(
            cli.check(&args, &[]).status.code(),
            Some(USAGE),
            "--hash {v}"
        );
    }
    assert!(!s.path("o").exists());
}
