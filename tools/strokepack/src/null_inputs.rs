//! Null and empty inputs, across every reader a device or build server
//! runs on untrusted bytes. Rust has no null; its equivalents here are empty
//! files, empty strings, NUL bytes and all-zero buffers. Each must be refused
//! with an error (fail closed): never read as "nothing to check", a default
//! value, or a fresh device, and never a panic.

use crate::device::{DeviceState, STATE_BYTES};
use crate::error::PackError;
use crate::manifest::{self, Clock, Entry, Manifest, Policy, validate_name};
use crate::merkle;
use crate::signing::{HYBRID_PUBLIC_BYTES, Scheme, SignKey, VerifyKey};
use crate::trust::{self, SignedRoot};

struct Now;
impl Clock for Now {
    fn now_unix(&self) -> Result<u64, PackError> {
        Ok(1_800_000_000)
    }
}

fn hybrid() -> VerifyKey {
    SignKey::generate(Scheme::Hybrid).unwrap().verify_key()
}

/// Empty, one NUL, and all-zero buffers of a few sizes (including the size
/// a valid file of that kind would have).
fn nullish(sizes: &[usize]) -> Vec<Vec<u8>> {
    let mut out = vec![vec![], vec![0u8]];
    out.extend(sizes.iter().map(|&n| vec![0u8; n]));
    out
}

#[test]
fn empty_and_zero_manifests_are_refused() {
    let key = hybrid();
    for bytes in nullish(&[4, 23, 64, 3500]) {
        let r = manifest::verify(&bytes, &key, Policy::default(), &Now);
        assert!(
            r.is_err(),
            "{} zero bytes accepted as a manifest",
            bytes.len()
        );
        let r = merkle::verify_proof(&bytes, &key, Policy::default(), &Now);
        assert!(r.is_err(), "{} zero bytes accepted as a proof", bytes.len());
    }
    // The magic alone, then nothing.
    for magic in [&b"SPM"[..], b"SPM\x01", b"SPP", b"SPP\x01"] {
        assert!(manifest::verify(magic, &key, Policy::default(), &Now).is_err());
        assert!(merkle::verify_proof(magic, &key, Policy::default(), &Now).is_err());
    }
    assert!(!merkle::is_proof(&[]));
}

#[test]
fn a_manifest_needs_entries() {
    // No entries: refused before any tree is built (so `merkle::root`,
    // which needs at least one leaf, is never reached).
    assert!(Manifest::build(1, 1_800_000_100, vec![]).is_err());
    // Zero version or expiry is "unset", not a value.
    let entry = Entry {
        name: "a".into(),
        release: 1,
        hash: crate::hash::Hash::from_slice(&[1; 32]),
    };
    assert!(Manifest::build(0, 1_800_000_100, vec![entry.clone()]).is_err());
    assert!(Manifest::build(1, 0, vec![entry.clone()]).is_err());
    let zero_release = Entry {
        release: 0,
        ..entry
    };
    assert!(Manifest::build(1, 1_800_000_100, vec![zero_release]).is_err());
    // An empty tree has no path and verifies nothing.
    let zero = crate::hash::Hash::from_slice(&[0; 32]);
    assert_eq!(merkle::verify_path(0, 0, zero, &[]), None);
    assert!(merkle::path(0, &[]).is_empty());
}

#[test]
fn empty_and_nul_names_are_refused() {
    for name in [&b""[..], b"\0", b"a\0", b"\0a", b"a\0b", b" ", b"\n"] {
        assert!(validate_name(name).is_err(), "{name:?}");
    }
    assert!(Entry::for_pack("", b"SPK").is_err());
    assert!(Entry::for_pack("a", b"").is_err(), "an empty pack");
    // A prefix never covers the empty name, and the empty prefix (refused
    // in roots anyway) covers nothing real.
    assert!(!trust::covers("planes/", ""));
    assert!(!trust::covers("", "a"));
}

#[test]
fn empty_and_zero_trust_roots_are_refused() {
    for bytes in nullish(&[4, 64, 4 + 16 + 1 + HYBRID_PUBLIC_BYTES + 4]) {
        assert!(
            SignedRoot::parse(&bytes).is_err(),
            "{} zero bytes",
            bytes.len()
        );
    }
    assert!(SignedRoot::parse(b"SPT").is_err());
    assert!(SignedRoot::parse(b"SPT\x01").is_err());
    // An all-zero key inside an otherwise well-formed root.
    let mut zero_key = b"SPT\x01".to_vec();
    zero_key.extend_from_slice(&1u64.to_be_bytes());
    zero_key.extend_from_slice(&1_900_000_000u64.to_be_bytes());
    zero_key.push(1);
    zero_key.extend(std::iter::repeat_n(0u8, HYBRID_PUBLIC_BYTES));
    zero_key.extend_from_slice(&[1, 1, 0, 0, 0]);
    assert!(SignedRoot::parse(&zero_key).is_err());
    assert!(VerifyKey::from_hybrid_bytes(Scheme::Hybrid, &[]).is_err());
    assert!(VerifyKey::from_hybrid_bytes(Scheme::Hybrid, &[0; HYBRID_PUBLIC_BYTES]).is_err());
}

#[test]
fn an_unsigned_root_is_never_trusted() {
    let role = hybrid().to_hybrid_bytes().unwrap();
    let root_key = hybrid().to_hybrid_bytes().unwrap();
    let root = trust::Root {
        version: 1,
        expires: 1_800_000_100,
        keys: vec![root_key, role],
        threshold: 1,
        root_keys: vec![0],
        roles: vec![trust::Role {
            name: "r".into(),
            keys: vec![1],
            prefixes: vec!["x/".into()],
        }],
        hash: crate::hash::HashSuite::Sha256,
    };
    let unsigned = SignedRoot::new(root).unwrap();
    assert!(unsigned.signatures.is_empty());
    assert!(unsigned.check_self().is_err(), "zero signatures");
    assert!(unsigned.check_current(&Now).is_err());
    let parsed = SignedRoot::parse(&unsigned.to_bytes()).unwrap();
    assert!(parsed.check_self().is_err());
}

#[test]
fn empty_root_specs_are_refused() {
    let no_keys = |_: &str| -> Result<VerifyKey, PackError> { Err(PackError::Format("x".into())) };
    for spec in [
        "",
        "\0",
        "# only a comment\n",
        "\n\n",
        "version\nexpires-in\nthreshold\n",
        "version 1\nexpires-in 60\nthreshold 1\n", // no keys
        "version 1\nexpires-in 60\nthreshold 1\nroot-key \0\n",
        "version 1\nexpires-in 60\nthreshold 1\nrole \0 keys a prefixes x/\n",
    ] {
        assert!(
            trust::root_from_spec(spec, 1_800_000_000, &no_keys).is_err(),
            "{spec:?}"
        );
    }
}

#[test]
fn empty_and_zero_device_state_is_refused_not_fresh() {
    let dir = std::env::temp_dir().join(format!("sp-null-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Only a missing file is a fresh device.
    assert_eq!(
        DeviceState::load(&dir.join("missing")).unwrap(),
        DeviceState::default()
    );
    for bytes in nullish(&[STATE_BYTES]) {
        let path = dir.join("state");
        std::fs::write(&path, &bytes).unwrap();
        assert!(
            DeviceState::load(&path).is_err(),
            "{} zero bytes loaded as a state",
            bytes.len()
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn empty_and_zero_keys_are_refused() {
    for text in [
        &b""[..],
        b"\0",
        b"\n",
        &[b'0'; 64],
        b"strokepack verify-key v1\n",
    ] {
        assert!(VerifyKey::from_key_file(text).is_err(), "{text:?}");
    }
    for text in [&b""[..], b"\0", b"\n", b"strokepack sign-key v1\n"] {
        assert!(SignKey::from_key_file(text).is_err(), "{text:?}");
    }
}
