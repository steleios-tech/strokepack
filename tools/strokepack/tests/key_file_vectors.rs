//! The shared key-file cases in docs/sfi/vectors.json, which every reader
//! (TypeScript, Go, Rust, Python, PHP, Java and this CLI) runs: ASCII hex
//! in either case decodes; lookalike letters, Unicode digits, a byte order
//! mark or any other byte are refused. Run through the real CLI.
//!
//! Each case is a flat object of string or null fields, so this reads it
//! without a JSON dependency.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Case {
    name: String,
    file: Vec<u8>,
    key: Option<String>,
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let at = line.find(&format!("\"{name}\":"))? + name.len() + 3;
    let rest = line[at..].trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let rest = rest.strip_prefix('"')?;
    Some(&rest[..rest.find('"')?])
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn cases() -> Vec<Case> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/sfi/vectors.json");
    let text = fs::read_to_string(path).expect("read docs/sfi/vectors.json");
    let start = text.find("\"keyFiles\": [").expect("keyFiles");
    let list = &text[start..start + text[start..].find(']').expect("end of keyFiles")];
    list.split('{')
        .skip(1)
        .map(|l| Case {
            name: field(l, "name").expect("name").to_string(),
            file: unhex(field(l, "file").expect("file")),
            key: field(l, "key").map(str::to_string),
        })
        .collect()
}

#[test]
fn the_cli_accepts_and_refuses_exactly_the_shared_key_files() {
    let cases = cases();
    assert!(cases.len() >= 30, "only {} cases", cases.len());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf =
        std::env::temp_dir().join(format!("strokepack-keyvec-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_strokepack"))
            .args(args)
            .current_dir(&dir)
            .env_remove("STROKEPACK_KEY_FILE")
            .env_remove("STROKEPACK_PASSPHRASE")
            .output()
            .unwrap()
    };
    // One pack, encrypted with the key every accepted case decodes to.
    let key = cases
        .iter()
        .find_map(|c| c.key.clone())
        .expect("an accepted case");
    fs::write(dir.join("ref.key"), format!("{key}\n")).unwrap();
    fs::write(dir.join("app.env"), "MODE=1\n").unwrap();
    let out = run(&[
        "pack",
        "app.env",
        "app.spk",
        "--encrypt",
        "--key-file",
        "ref.key",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (i, c) in cases.iter().enumerate() {
        let key_file = format!("case-{i}.key");
        let output = format!("out-{i}.env");
        fs::write(dir.join(&key_file), &c.file).unwrap();
        let out = run(&["unpack", "app.spk", &output, "--key-file", &key_file]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        match c.key {
            Some(_) => {
                assert!(out.status.success(), "{}: refused\n{stderr}", c.name);
                assert_eq!(
                    fs::read(dir.join(&output)).unwrap(),
                    b"MODE=1\n",
                    "{}",
                    c.name
                );
            }
            None => {
                assert!(!out.status.success(), "{}: accepted", c.name);
                assert!(
                    matches!(out.status.code(), Some(10 | 11 | 15)),
                    "{}: exit {:?}\n{stderr}",
                    c.name,
                    out.status.code()
                );
                assert!(!stderr.contains("panicked"), "{}", c.name);
                assert!(!dir.join(&output).exists(), "{}: wrote output", c.name);
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
