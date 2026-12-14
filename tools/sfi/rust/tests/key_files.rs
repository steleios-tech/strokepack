//! The shared key-file cases in docs/sfi/vectors.json, which every reader
//! runs: ASCII hex in either case decodes; lookalikes, Unicode digits, a
//! byte order mark or any other byte are refused.

// A test crate: failing loudly is how a test reports. clippy.toml allows this
// inside #[test] functions; this covers the helpers next to them too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{hex, to_hex, vectors};
use sfi::{parse_key_file, SfiError};

#[test]
fn shared_key_file_cases() {
    let v = vectors();
    let cases = v["keyFiles"].as_array().expect("keyFiles");
    assert!(cases.len() >= 30, "only {} cases", cases.len());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = parse_key_file(&hex(c["file"].as_str().unwrap()));
        match (c["key"].as_str(), got) {
            (Some(want), Ok(key)) => assert_eq!(to_hex(key.as_bytes()), want, "{name}"),
            (Some(_), Err(e)) => panic!("{name}: refused: {e}"),
            (None, Err(e)) => assert!(matches!(e, SfiError::KeyFile), "{name}: {e}"),
            (None, Ok(_)) => panic!("{name}: accepted"),
        }
    }
}
