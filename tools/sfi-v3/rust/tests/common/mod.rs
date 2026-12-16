//! Shared test helpers: the repository's vectors, and a test-only writer.
#![allow(dead_code)]

use serde_json::Value;
use sfi::{pack_trits, IndexCipher, MasterKey, Suite, NONCE_BYTES, STROKES};

pub const NONCE: [u8; NONCE_BYTES] = [7; NONCE_BYTES];

pub fn vectors(name: &str) -> Value {
    let path = format!("{}/../../../tests/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect(&path);
    serde_json::from_str(&text).expect("vectors parse")
}

pub fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn key(v: &Value) -> MasterKey {
    MasterKey::from_bytes(hex(&v["key"]).try_into().unwrap())
}

pub fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

/// A plain stroke stream built field by field, right or wrong.
#[derive(Default, Clone)]
pub struct Stream(pub Vec<u8>);

impl Stream {
    pub fn push(mut self, value: u32, width: u32) -> Self {
        let digits = (0..width).rev().map(|i| (value / 3u32.pow(i) % 3) as u8);
        self.0.extend(digits);
        self
    }

    pub fn language(self, code: &str) -> Self {
        let start = self.push(code.len() as u32 - 2, 1);
        code.bytes()
            .fold(start, |s, b| s.push(u32::from(b - b'a'), 3))
    }

    /// One language, then the given code points.
    pub fn start(language: &str, code_points: &[u32]) -> Self {
        let s = Self::default().push(0, 4).language(language);
        let s = s.push(code_points.len() as u32 - 1, 11);
        code_points
            .iter()
            .fold(s, |s, &cp| s.push(cp, STROKES as u32))
    }

    /// Encrypted and packed, but not yet in a file.
    pub fn packed(&self, key: &MasterKey, suite: Suite) -> Vec<u8> {
        let mut trits = self.0.clone();
        let cipher = IndexCipher::new(key, suite).unwrap();
        cipher.encrypt(&mut trits, &NONCE).unwrap();
        pack_trits(&trits).unwrap()
    }

    /// A correctly signed file, as a faulty writer with the key could make.
    pub fn seal(&self, key: &MasterKey, suite: Suite, words: u32) -> Vec<u8> {
        sign(
            key,
            suite,
            words,
            self.0.len() as u32,
            &self.packed(key, suite),
        )
    }
}

pub fn sign(key: &MasterKey, suite: Suite, words: u32, trits: u32, packed: &[u8]) -> Vec<u8> {
    let mut file = b"SFI".to_vec();
    file.extend([3, suite.id()]);
    file.extend(words.to_be_bytes());
    file.extend(trits.to_be_bytes());
    file.extend(NONCE);
    file.extend(packed);
    let tag = IndexCipher::new(key, suite).unwrap().tag(&file).unwrap();
    file.extend(tag);
    file
}
