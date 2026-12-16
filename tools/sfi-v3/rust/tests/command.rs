//! The `sfi` command: building, searching, and refusing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const KEY: &str = "abababababababababababababababababababababababababababababababab";

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("sfi-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        let folder = Self(path);
        folder.write("key", KEY.as_bytes());
        folder.write(
            "words.txt",
            "chat\tfr\nchat\r\nchar\n\nशांति\n🚀\n".as_bytes(),
        );
        folder
    }

    fn at(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, data: &[u8]) -> String {
        fs::write(self.0.join(name), data).unwrap();
        self.at(name)
    }

    /// The exit code, standard output and standard error.
    fn run(&self, key: &str, args: &[&str]) -> (i32, String, String) {
        let done = Command::new(env!("CARGO_BIN_EXE_sfi"))
            .env("INDEX_KEY_FILE", self.at(key))
            .args(args)
            .output()
            .unwrap();
        let text = |b| String::from_utf8(b).unwrap();
        let (out, err) = (text(done.stdout), text(done.stderr));
        assert!(!err.contains(KEY) && !out.contains(KEY));
        (done.status.code().unwrap(), out, err)
    }

    fn fails(&self, key: &str, args: &[&str], want: &str) {
        let (code, out, err) = self.run(key, args);
        assert_eq!((code, out.as_str()), (1, ""), "{args:?}");
        assert!(err.contains(want), "{args:?}: {err}");
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn builds_describes_and_searches() {
    let f = Folder::new("good");
    for (flag, suite) in [
        (None, "aes-256-ctr-sha384"),
        (Some("--sha512"), "aes-256-ctr-sha512"),
    ] {
        let (file, words) = (f.at("a.sfi"), f.at("words.txt"));
        let mut args = vec!["build", &file, &words];
        args.extend(flag);
        let (code, built, err) = f.run("key", &args);
        assert_eq!((code, err.as_str()), (0, ""));
        let start = format!("{{\"suite\":\"{suite}\",\"words\":5,");
        assert!(built.starts_with(&start), "{built}");
        assert_eq!(f.run("none", &["info", &file]), (0, built, String::new()));
        let want = "1.0000\tchat\tfr\n1.0000\tchat\ten\n0.9808\tchar\ten\n";
        let found = f.run("key", &["search", &file, "chat", "fr", "3"]);
        assert_eq!(found, (0, want.to_owned(), String::new()));
        let want = "1\tchat\tfr\n1\tchat\ten\n2\tchar\ten\n";
        let found = f.run("key", &["typed", &file, "chta", "fr", "3"]);
        assert_eq!(found, (0, want.to_owned(), String::new()));
    }
}

#[test]
fn a_failed_build_keeps_the_old_file_and_leaves_nothing_behind() {
    let f = Folder::new("keep");
    let (file, words) = (f.at("a.sfi"), f.at("words.txt"));
    assert_eq!(f.run("key", &["build", &file, &words]).0, 0);
    let before = fs::read(&file).unwrap();
    let bad = f.write("bad.txt", b"fine\n\nnot fine\n");
    f.fails("key", &["build", &file, &bad], "word list line 3: ");
    let empty = f.write("empty.txt", b"\n");
    f.fails("key", &["build", &file, &empty], "at least one word");
    assert_eq!(fs::read(&file).unwrap(), before);
    // The target is a folder, so only the last step, the rename, can fail.
    fs::create_dir_all(f.0.join("folder.sfi/inside")).unwrap();
    f.fails("key", &["build", &f.at("folder.sfi"), &words], "error: ");
    let names = fs::read_dir(&f.0).unwrap().map(|e| e.unwrap().file_name());
    assert!(!names
        .into_iter()
        .any(|n| n.to_string_lossy().contains(".tmp-")));
}

#[test]
fn words_that_are_too_long_are_counted() {
    let f = Folder::new("long");
    let list = format!("{}\n{}\n", "a".repeat(24), "a".repeat(25));
    let list = f.write("long.txt", list.as_bytes());
    let (code, out, err) = f.run("key", &["build", &f.at("a.sfi"), &list]);
    assert_eq!(code, 0);
    assert!(out.contains("\"words\":1,"));
    assert_eq!(err, "warning: left out 1 words of over 24 characters\n");
}

#[test]
fn refusals() {
    let f = Folder::new("bad");
    let (file, words) = (f.at("a.sfi"), f.at("words.txt"));
    f.run("key", &["build", &file, &words]);
    f.write("other", "cd".repeat(32).as_bytes());
    f.write("short", &KEY.as_bytes()[1..]);
    f.write("big", &[b'0'; 129]);
    f.fails("other", &["search", &file, "a"], "wrong key or damaged");
    f.fails("short", &["search", &file, "a"], "64 hex");
    f.fails("big", &["build", &file, &words], "too large");
    f.fails("none", &["build", &file, &words], "error: ");
    f.fails("key", &["search", &file, "a b"], "unsupported character");
    f.fails("key", &["search", &words, "a"], "not a sealed index");
    f.fails("key", &["info", &words], "not a sealed index");
    f.fails("key", &["build", &words, &words], "end in .sfi");
    f.fails("key", &["build", &file, &words, "xx"], "unknown language");
    for limit in ["0", "x", "1001", "1.5"] {
        f.fails("key", &["search", &file, "a", "en", limit], "limit");
        f.fails("key", &["typed", &file, "a", "en", limit], "limit");
    }
    let no_key = Command::new(env!("CARGO_BIN_EXE_sfi"))
        .env_remove("INDEX_KEY_FILE")
        .args(["search", &file, "a"])
        .output()
        .unwrap();
    assert!(String::from_utf8(no_key.stderr)
        .unwrap()
        .contains("INDEX_KEY_FILE"));
    for args in [
        &[][..],
        &["info"],
        &["build", "a.sfi"],
        &["search", "a", "b", "c", "1", "more"],
        &["typed", "a"],
        &["typed", "a", "b", "c", "1", "more"],
    ] {
        let (code, _, err) = f.run("key", args);
        assert_eq!(code, 2);
        assert!(err.starts_with("usage"));
    }
}
