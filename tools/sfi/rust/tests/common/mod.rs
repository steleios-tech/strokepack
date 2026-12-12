//! Shared test helpers: vectors, hex, and a test-only sealer (writer).
#![allow(dead_code)]

use serde_json::Value;
use sfi::{pack_trits, CipherSuite, MasterKey, SurfaceCipher, STROKES};

pub fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../docs/sfi/vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("read docs/sfi/vectors.json");
    serde_json::from_str(&text).expect("vectors.json parses")
}

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn key(v: &Value) -> MasterKey {
    MasterKey::from_bytes(hex(v["key"].as_str().unwrap()).try_into().unwrap())
}

pub fn nonce(v: &Value) -> [u8; 12] {
    hex(v["nonce"].as_str().unwrap()).try_into().unwrap()
}

pub fn suite_file(v: &Value, name: &str) -> Vec<u8> {
    let s = v["suites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .expect("suite in vectors");
    hex(s["file"].as_str().unwrap())
}

/// Builds a plain stroke stream (spec §3) from raw numbers.
#[derive(Default)]
pub struct Stream(pub Vec<u8>);

impl Stream {
    pub fn push(&mut self, value: u32, width: usize) -> &mut Self {
        for i in (0..width).rev() {
            self.0.push(((value / 3u32.pow(i as u32)) % 3) as u8);
        }
        self
    }

    /// A well-formed stream for `alphabet` and words given as positions.
    pub fn index(alphabet: &[u32], words: &[Vec<u32>]) -> Self {
        let mut s = Stream::default();
        s.push(alphabet.len() as u32 - 1, 5);
        for &cp in alphabet {
            s.push(cp, STROKES);
        }
        for w in words {
            s.push(w.len() as u32 - 1, 3);
            for &p in w {
                s.push(p, 5);
            }
        }
        s
    }
}

/// Encrypts and tags a plain stream exactly as a writer would. Lets tests
/// reach the post-tag validation with a correctly authenticated file.
pub fn seal_packed(
    key: &MasterKey,
    suite: CipherSuite,
    lang: &str,
    words: u32,
    trits: u32,
    nonce: &[u8; 12],
    packed: &[u8],
) -> Vec<u8> {
    let mut out = b"SFI".to_vec();
    out.push(2);
    out.push(suite.id());
    out.push(lang.len() as u8);
    out.extend_from_slice(lang.as_bytes());
    out.extend_from_slice(&words.to_be_bytes());
    out.extend_from_slice(&trits.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(packed);
    let tag = SurfaceCipher::new(key, suite).unwrap().tag(&out).unwrap();
    out.extend_from_slice(&tag);
    out
}

pub fn encrypt(key: &MasterKey, suite: CipherSuite, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
    let c = SurfaceCipher::new(key, suite).unwrap();
    let k = c.keystream(nonce, plain.len()).unwrap();
    plain.iter().zip(k).map(|(p, x)| (p + x) % 3).collect()
}

pub fn seal(
    key: &MasterKey,
    suite: CipherSuite,
    lang: &str,
    words: u32,
    nonce: &[u8; 12],
    plain: &[u8],
) -> Vec<u8> {
    let packed = pack_trits(&encrypt(key, suite, nonce, plain)).unwrap();
    seal_packed(key, suite, lang, words, plain.len() as u32, nonce, &packed)
}
