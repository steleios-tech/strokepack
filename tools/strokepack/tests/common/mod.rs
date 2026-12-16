//! Shared by the tests that write helper scripts and run them.

use std::path::Path;
#[cfg(unix)]
use std::process::Command;

/// Makes a script runnable. Another process writes the final copy: while this
/// one holds a script open for writing, a test on another thread can start a
/// program that inherits the open file, and Linux then refuses to run the
/// script ("Text file busy").
pub fn make_executable(p: &Path) {
    #[cfg(unix)]
    {
        let copy = r#"cp "$1" "$1.new" && chmod 700 "$1.new" && mv "$1.new" "$1""#;
        let done = Command::new("sh").args(["-c", copy, "sh"]).arg(p).status();
        assert!(done.unwrap().success(), "{}", p.display());
    }
    let _ = p;
}
