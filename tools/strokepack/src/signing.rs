//! Pack signatures: Ed25519, or hybrid Ed25519 + ML-DSA-65.
//!
//! Encryption keys are shared: every device that can unpack can also make a
//! pack that unpacks. A signature splits those powers. Only the build server
//! holds the signing (private) key; devices hold just the verify (public)
//! key, so a captured device can still read packs but can never make one the
//! fleet accepts.
//!
//! Hybrid signing protects updates against a future quantum computer: Shor's
//! algorithm would break Ed25519, but not ML-DSA (FIPS 204), and ML-DSA is
//! young, so Ed25519 stays as a second, well-studied lock. A hybrid pack
//! carries both signatures over the same bytes and a hybrid verify key
//! accepts it only when **both** are valid: forging an update needs breaking
//! both algorithms.
//!
//! Key files:
//!  - Ed25519 only (unchanged format): 64 hex characters plus an optional
//!    line ending; the private file holds the 32-byte seed, the public file
//!    the 32-byte public key.
//!  - Hybrid: three labelled lines, LF or CRLF, in this order (private
//!    file, then public file; the ML-DSA seed is the FIPS 204 KeyGen seed,
//!    the public key is 1952 bytes):
//!
//! ```text
//! strokepack sign-key v1        strokepack verify-key v1
//! ed25519 <64 hex seed>         ed25519 <64 hex public key>
//! ml-dsa-65 <64 hex seed>       ml-dsa-65 <3904 hex public key>
//! ```
//!
//! Rules a device follows (fail closed):
//!  - hybrid key + hybrid pack: both signatures must verify;
//!  - hybrid key + Ed25519-only pack: refused (no downgrade);
//!  - Ed25519 key + hybrid pack: the Ed25519 signature is checked, so devices
//!    can move to hybrid keys one at a time after the build server has.

use crate::cipher::random_bytes;
use crate::error::PackError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65};
use zeroize::{Zeroize, Zeroizing};

pub const ED25519_SIG_BYTES: usize = 64;
pub const ML_DSA_SIG_BYTES: usize = 3309;
pub const ML_DSA_PUBLIC_BYTES: usize = 1952;
pub const HYBRID_SIG_BYTES: usize = ED25519_SIG_BYTES + ML_DSA_SIG_BYTES;
/// FIPS 204 context string: an ML-DSA signature made for a pack can never be
/// valid for any other use of the same key.
pub const ML_DSA_CONTEXT: &[u8] = b"strokepack/pack/v1";
/// FIPS 204 context string for update manifests (see `manifest`): a pack
/// signature can never pass as a manifest signature, or the reverse.
pub const ML_DSA_MANIFEST_CONTEXT: &[u8] = b"strokepack/manifest/v1";
/// ML-DSA context for Merkle manifest roots.
pub const ML_DSA_MERKLE_CONTEXT: &[u8] = b"strokepack/merkle-root/v1";
/// ML-DSA context for trust roots (see `trust`): a root signature can never
/// pass for a pack or manifest signature, or the reverse.
pub const ML_DSA_ROOT_CONTEXT: &[u8] = b"strokepack/root/v1";
/// A hybrid verify key as raw bytes (trust roots): Ed25519 32 | ML-DSA 1952.
pub const HYBRID_PUBLIC_BYTES: usize = 32 + ML_DSA_PUBLIC_BYTES;
/// Largest signing or verify key file read (a hybrid public file is ~4 KB).
pub const MAX_SIGN_KEY_FILE_BYTES: usize = 8192;

const SIGN_HEADER: &str = "strokepack sign-key v1";
const VERIFY_HEADER: &str = "strokepack verify-key v1";

/// Which signatures a pack carries, or a key makes or requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Ed25519,
    Hybrid,
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Scheme::Ed25519 => "ed25519",
            Scheme::Hybrid => "ed25519+ml-dsa-65",
        }
    }

    pub fn signature_bytes(self) -> usize {
        match self {
            Scheme::Ed25519 => ED25519_SIG_BYTES,
            Scheme::Hybrid => HYBRID_SIG_BYTES,
        }
    }
}

/// What a signature is for. Each purpose has its own ML-DSA context string;
/// for Ed25519 (no context) the signed bytes themselves differ ("SPK" vs
/// "SPM" magic), so neither kind can stand in for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Pack,
    Manifest,
    /// The signed root of a Merkle manifest ("SPR" magic).
    MerkleRoot,
    /// A trust root: the keys a device trusts ("SPT" magic).
    Root,
}

impl Purpose {
    fn context(self) -> &'static [u8] {
        match self {
            Purpose::Pack => ML_DSA_CONTEXT,
            Purpose::Manifest => ML_DSA_MANIFEST_CONTEXT,
            Purpose::MerkleRoot => ML_DSA_MERKLE_CONTEXT,
            Purpose::Root => ML_DSA_ROOT_CONTEXT,
        }
    }
}

fn key_error(what: &str, why: &str) -> PackError {
    PackError::Passphrase(format!("{what} {why}"))
}

/// Hex into `out`; refuses wrong lengths, non-hex and all-zero keys.
fn decode_hex(hex: &[u8], out: &mut [u8], what: &str) -> Result<(), PackError> {
    if hex.len() != out.len() * 2 {
        return Err(key_error(what, "has a field of the wrong length"));
    }
    let digit = |c: u8| {
        (c as char)
            .to_digit(16)
            .map(|d| d as u8)
            .ok_or_else(|| key_error(what, "holds a character that is not hex"))
    };
    for (o, pair) in out.iter_mut().zip(hex.chunks(2)) {
        *o = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    if out.iter().all(|&b| b == 0) {
        return Err(key_error(what, "is all zeros"));
    }
    Ok(())
}

/// The classic file: 64 hex characters, optional line ending.
fn parse_hex32(text: &[u8], what: &str) -> Result<Zeroizing<[u8; 32]>, PackError> {
    let text = text
        .strip_suffix(b"\n")
        .map(|t| t.strip_suffix(b"\r").unwrap_or(t))
        .unwrap_or(text);
    if text.len() != 64 {
        return Err(key_error(what, "must hold 64 hex characters"));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    decode_hex(text, out.as_mut(), what)?;
    Ok(out)
}

/// A labelled hybrid file: exactly the header, `ed25519 <hex>` and
/// `ml-dsa-65 <hex>`, each line ending in LF or CRLF (the last may have no
/// ending). Returns the two hex fields.
fn parse_labelled<'a>(
    text: &'a [u8],
    header: &str,
    what: &str,
) -> Result<(&'a [u8], &'a [u8]), PackError> {
    let bad = || key_error(what, "is not a valid hybrid key file");
    let body = text.strip_suffix(b"\n").unwrap_or(text);
    let lines: Vec<&[u8]> = body
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect();
    if lines.len() != 3 || lines[0] != header.as_bytes() || lines.iter().any(|l| l.contains(&b'\r'))
    {
        return Err(bad());
    }
    let ed = lines[1].strip_prefix(b"ed25519 ").ok_or_else(bad)?;
    let pq = lines[2].strip_prefix(b"ml-dsa-65 ").ok_or_else(bad)?;
    Ok((ed, pq))
}

fn is_labelled(text: &[u8]) -> bool {
    text.starts_with(b"strokepack ")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The ML-DSA half of a private key. The expanded key wipes itself on drop
/// (ml-dsa's "zeroize" feature); the seed copy is wiped here.
struct PqSigner {
    seed: B32,
    key: ExpandedSigningKey<MlDsa65>,
}

impl Drop for PqSigner {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// The private key: lives only on the build server.
pub struct SignKey {
    ed: SigningKey,
    pq: Option<Box<PqSigner>>,
}

impl SignKey {
    /// A new random key: hybrid, or Ed25519 only for fleets whose devices
    /// cannot take hybrid verify keys yet.
    pub fn generate(scheme: Scheme) -> Result<SignKey, PackError> {
        let ed = SigningKey::from_bytes(&Zeroizing::new(random_bytes::<32>()?));
        let pq = match scheme {
            Scheme::Ed25519 => None,
            Scheme::Hybrid => Some(Self::pq_from_seed(&Zeroizing::new(random_bytes::<32>()?))),
        };
        Ok(SignKey { ed, pq })
    }

    fn pq_from_seed(seed: &[u8; 32]) -> Box<PqSigner> {
        let seed = B32::from(*seed);
        let key = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
        Box::new(PqSigner { seed, key })
    }

    pub fn from_key_file(text: &[u8]) -> Result<SignKey, PackError> {
        const WHAT: &str = "signing key file";
        if !is_labelled(text) {
            return Ok(SignKey {
                ed: SigningKey::from_bytes(&*parse_hex32(text, WHAT)?),
                pq: None,
            });
        }
        let (ed_hex, pq_hex) = parse_labelled(text, SIGN_HEADER, WHAT)?;
        let mut ed = Zeroizing::new([0u8; 32]);
        decode_hex(ed_hex, ed.as_mut(), WHAT)?;
        let mut pq = Zeroizing::new([0u8; 32]);
        decode_hex(pq_hex, pq.as_mut(), WHAT)?;
        Ok(SignKey {
            ed: SigningKey::from_bytes(&ed),
            pq: Some(Self::pq_from_seed(&pq)),
        })
    }

    pub fn to_key_file(&self) -> Zeroizing<String> {
        Zeroizing::new(match &self.pq {
            None => format!("{}\n", hex(&self.ed.to_bytes())),
            Some(pq) => format!(
                "{SIGN_HEADER}\ned25519 {}\nml-dsa-65 {}\n",
                hex(&self.ed.to_bytes()),
                hex(&pq.seed)
            ),
        })
    }

    pub fn scheme(&self) -> Scheme {
        if self.pq.is_some() {
            Scheme::Hybrid
        } else {
            Scheme::Ed25519
        }
    }

    pub fn verify_key(&self) -> VerifyKey {
        VerifyKey {
            ed: self.ed.verifying_key(),
            pq: self.pq.as_ref().map(|p| Box::new(p.key.verifying_key())),
        }
    }

    /// The Ed25519 signature, then (hybrid) the ML-DSA-65 signature, both
    /// over `message`. ML-DSA signing is hedged (FIPS 204 randomized
    /// signing): fresh randomness each time, mixed with the key, which
    /// resists fault and side-channel attacks better than the deterministic
    /// variant.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, PackError> {
        self.sign_for(message, Purpose::Pack)
    }

    /// Like `sign`, for the given purpose (its ML-DSA context string).
    pub fn sign_for(&self, message: &[u8], purpose: Purpose) -> Result<Vec<u8>, PackError> {
        let mut out = Vec::with_capacity(self.scheme().signature_bytes());
        out.extend_from_slice(&self.ed.sign(message).to_bytes());
        if let Some(pq) = &self.pq {
            let sig = pq
                .key
                .sign_randomized(message, purpose.context(), &mut SysRng)
                .map_err(|_| PackError::Signature("ML-DSA signing failed".into()))?;
            out.extend_from_slice(&sig.encode());
        }
        Ok(out)
    }
}

/// The public key: safe to put on every device.
#[derive(Clone)]
pub struct VerifyKey {
    ed: VerifyingKey,
    pq: Option<Box<ml_dsa::VerifyingKey<MlDsa65>>>,
}

impl VerifyKey {
    /// Refuses bytes that are not a valid curve point, and weak (small-order)
    /// Ed25519 keys, for which forged signatures would verify.
    pub fn from_key_file(text: &[u8]) -> Result<VerifyKey, PackError> {
        const WHAT: &str = "verify key file";
        let (ed_bytes, pq) = if is_labelled(text) {
            let (ed_hex, pq_hex) = parse_labelled(text, VERIFY_HEADER, WHAT)?;
            let mut ed = [0u8; 32];
            decode_hex(ed_hex, &mut ed, WHAT)?;
            let mut pq = vec![0u8; ML_DSA_PUBLIC_BYTES];
            decode_hex(pq_hex, &mut pq, WHAT)?;
            let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pq.as_slice())
                .map_err(|_| key_error(WHAT, "has a wrong-size ML-DSA key"))?;
            (
                ed,
                Some(Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc))),
            )
        } else {
            (*parse_hex32(text, WHAT)?, None)
        };
        let ed = VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|_| key_error(WHAT, "is not a valid key"))?;
        if ed.is_weak() {
            return Err(key_error(WHAT, "holds a weak key"));
        }
        Ok(VerifyKey { ed, pq })
    }

    /// Raw bytes of a hybrid key (Ed25519 32 | ML-DSA 1952); `None` for an
    /// Ed25519-only key, which trust roots don't take.
    pub fn to_hybrid_bytes(&self) -> Option<Vec<u8>> {
        self.pq.as_ref().map(|pq| {
            let mut out = Vec::with_capacity(HYBRID_PUBLIC_BYTES);
            out.extend_from_slice(self.ed.as_bytes());
            out.extend_from_slice(&pq.encode());
            out
        })
    }

    /// The reverse of `to_hybrid_bytes`, with the same checks as a key file
    /// (valid point, not weak).
    pub fn from_hybrid_bytes(bytes: &[u8]) -> Result<VerifyKey, PackError> {
        const WHAT: &str = "trust root key";
        if bytes.len() != HYBRID_PUBLIC_BYTES {
            return Err(key_error(WHAT, "has the wrong length"));
        }
        let (ed_bytes, pq_bytes) = bytes.split_at(32);
        let ed_bytes: [u8; 32] = ed_bytes.try_into().expect("split at 32");
        if ed_bytes.iter().all(|&b| b == 0) || pq_bytes.iter().all(|&b| b == 0) {
            return Err(key_error(WHAT, "is all zeros"));
        }
        let ed = VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|_| key_error(WHAT, "is not a valid key"))?;
        if ed.is_weak() {
            return Err(key_error(WHAT, "holds a weak key"));
        }
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pq_bytes)
            .map_err(|_| key_error(WHAT, "has a wrong-size ML-DSA key"))?;
        Ok(VerifyKey {
            ed,
            pq: Some(Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc))),
        })
    }

    pub fn to_key_file(&self) -> String {
        match &self.pq {
            None => format!("{}\n", hex(self.ed.as_bytes())),
            Some(pq) => format!(
                "{VERIFY_HEADER}\ned25519 {}\nml-dsa-65 {}\n",
                hex(self.ed.as_bytes()),
                hex(&pq.encode())
            ),
        }
    }

    /// What this key requires: a hybrid key refuses Ed25519-only packs.
    pub fn scheme(&self) -> Scheme {
        if self.pq.is_some() {
            Scheme::Hybrid
        } else {
            Scheme::Ed25519
        }
    }

    /// Checks `signature`, made with `pack_scheme`, over `message`. Ed25519
    /// is verified strictly (no non-canonical or malleable signatures). With
    /// a hybrid key both signatures are always checked, and both must pass.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        pack_scheme: Scheme,
    ) -> Result<(), PackError> {
        self.verify_for(message, signature, pack_scheme, Purpose::Pack)
    }

    /// Like `verify`, for the given purpose (its ML-DSA context string).
    pub fn verify_for(
        &self,
        message: &[u8],
        signature: &[u8],
        pack_scheme: Scheme,
        purpose: Purpose,
    ) -> Result<(), PackError> {
        if signature.len() != pack_scheme.signature_bytes() {
            return Err(PackError::Signature(
                "signature has the wrong length".into(),
            ));
        }
        if self.scheme() == Scheme::Hybrid && pack_scheme == Scheme::Ed25519 {
            return Err(PackError::Signature(format!(
                "{} has only an Ed25519 signature, but this verify key requires ed25519+ml-dsa-65",
                match purpose {
                    Purpose::Pack => "pack",
                    Purpose::Manifest => "manifest",
                    Purpose::MerkleRoot => "manifest root",
                    Purpose::Root => "trust root",
                }
            )));
        }
        let (ed_sig, pq_sig) = signature.split_at(ED25519_SIG_BYTES);
        let ed_ok = <[u8; ED25519_SIG_BYTES]>::try_from(ed_sig).is_ok_and(|s| {
            self.ed
                .verify_strict(message, &Signature::from_bytes(&s))
                .is_ok()
        });
        let pq_ok = match &self.pq {
            None => true, // Ed25519 key: the ML-DSA part, if any, is not checked
            Some(pq) => EncodedSignature::<MlDsa65>::try_from(pq_sig)
                .ok()
                .and_then(|enc| ml_dsa::Signature::<MlDsa65>::decode(&enc))
                .is_some_and(|sig| pq.verify_with_context(message, purpose.context(), &sig)),
        };
        if ed_ok && pq_ok {
            Ok(())
        } else {
            Err(PackError::Signature(match purpose {
                Purpose::Pack => "pack is not signed by the trusted key".into(),
                Purpose::Manifest => "manifest is not signed by the trusted key".into(),
                Purpose::MerkleRoot => "manifest root is not signed by the trusted key".into(),
                Purpose::Root => "trust root signature does not verify".into(),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(scheme: Scheme) -> (SignKey, VerifyKey) {
        let k = SignKey::generate(scheme).unwrap();
        let v = k.verify_key();
        (k, v)
    }

    #[test]
    fn sizes_and_names() {
        assert_eq!(HYBRID_SIG_BYTES, 3373);
        assert_eq!(Scheme::Hybrid.name(), "ed25519+ml-dsa-65");
        assert_eq!(Scheme::Ed25519.signature_bytes(), 64);
        let (k, v) = pair(Scheme::Hybrid);
        assert_eq!(k.sign(b"m").unwrap().len(), HYBRID_SIG_BYTES);
        assert_eq!((k.scheme(), v.scheme()), (Scheme::Hybrid, Scheme::Hybrid));
        let (k, v) = pair(Scheme::Ed25519);
        assert_eq!(k.sign(b"m").unwrap().len(), 64);
        assert_eq!((k.scheme(), v.scheme()), (Scheme::Ed25519, Scheme::Ed25519));
    }

    #[test]
    fn sign_and_verify_both_schemes() {
        for s in [Scheme::Ed25519, Scheme::Hybrid] {
            let (k, v) = pair(s);
            let sig = k.sign(b"pack bytes").unwrap();
            assert!(v.verify(b"pack bytes", &sig, s).is_ok(), "{s:?}");
        }
    }

    #[test]
    fn hybrid_signing_is_hedged() {
        let (k, v) = pair(Scheme::Hybrid);
        let a = k.sign(b"m").unwrap();
        let b = k.sign(b"m").unwrap();
        assert_eq!(a[..64], b[..64], "Ed25519 is deterministic");
        assert_ne!(a[64..], b[64..], "ML-DSA uses fresh randomness");
        assert!(v.verify(b"m", &a, Scheme::Hybrid).is_ok());
        assert!(v.verify(b"m", &b, Scheme::Hybrid).is_ok());
    }

    #[test]
    fn any_change_in_either_signature_fails() {
        let (k, v) = pair(Scheme::Hybrid);
        let sig = k.sign(b"pack bytes").unwrap();
        assert!(v.verify(b"pack bytez", &sig, Scheme::Hybrid).is_err());
        for i in [0, 10, 63, 64, 65, 2000, HYBRID_SIG_BYTES - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert!(
                v.verify(b"pack bytes", &bad, Scheme::Hybrid).is_err(),
                "byte {i}"
            );
        }
        let short = &sig[..HYBRID_SIG_BYTES - 1];
        assert!(v.verify(b"pack bytes", short, Scheme::Hybrid).is_err());
        let zeros = vec![0u8; HYBRID_SIG_BYTES];
        assert!(v.verify(b"pack bytes", &zeros, Scheme::Hybrid).is_err());
    }

    #[test]
    fn both_halves_are_required() {
        let (k, v) = pair(Scheme::Hybrid);
        let other = SignKey::generate(Scheme::Hybrid).unwrap();
        let good = k.sign(b"m").unwrap();
        let theirs = other.sign(b"m").unwrap();
        let mut mixed = good[..64].to_vec();
        mixed.extend_from_slice(&theirs[64..]);
        assert!(
            v.verify(b"m", &mixed, Scheme::Hybrid).is_err(),
            "foreign ML-DSA half"
        );
        let mut mixed = theirs[..64].to_vec();
        mixed.extend_from_slice(&good[64..]);
        assert!(
            v.verify(b"m", &mixed, Scheme::Hybrid).is_err(),
            "foreign Ed25519 half"
        );
    }

    #[test]
    fn ml_dsa_context_is_bound() {
        let (k, v) = pair(Scheme::Hybrid);
        let pq = &k.pq.as_ref().unwrap().key;
        let other_use = pq
            .sign_randomized(b"m", b"some other use", &mut SysRng)
            .unwrap()
            .encode();
        let no_context = pq.sign_randomized(b"m", b"", &mut SysRng).unwrap().encode();
        for pq_sig in [&other_use, &no_context] {
            let mut sig = k.sign(b"m").unwrap()[..64].to_vec();
            sig.extend_from_slice(pq_sig);
            assert!(v.verify(b"m", &sig, Scheme::Hybrid).is_err());
        }
    }

    #[test]
    fn purposes_are_separated() {
        let (k, v) = pair(Scheme::Hybrid);
        let pack_sig = k.sign(b"m").unwrap();
        let man_sig = k.sign_for(b"m", Purpose::Manifest).unwrap();
        assert!(
            v.verify_for(b"m", &man_sig, Scheme::Hybrid, Purpose::Manifest)
                .is_ok()
        );
        assert!(v.verify(b"m", &man_sig, Scheme::Hybrid).is_err());
        assert!(
            v.verify_for(b"m", &pack_sig, Scheme::Hybrid, Purpose::Manifest)
                .is_err()
        );
    }

    #[test]
    fn hybrid_key_refuses_downgrade_classic_key_accepts_hybrid() {
        let (hk, hv) = pair(Scheme::Hybrid);
        // An Ed25519-only signature by the very same Ed25519 key: refused.
        let classic_sig = hk.sign(b"m").unwrap()[..64].to_vec();
        let err = hv.verify(b"m", &classic_sig, Scheme::Ed25519).unwrap_err();
        assert!(
            err.to_string().contains("requires ed25519+ml-dsa-65"),
            "{err}"
        );
        // A device still on the Ed25519 public key checks the Ed25519 half.
        let classic_v = VerifyKey {
            ed: hv.ed,
            pq: None,
        };
        let sig = hk.sign(b"m").unwrap();
        assert!(classic_v.verify(b"m", &sig, Scheme::Hybrid).is_ok());
        let mut bad = sig.clone();
        bad[5] ^= 1;
        assert!(classic_v.verify(b"m", &bad, Scheme::Hybrid).is_err());
    }

    #[test]
    fn other_key_fails() {
        for s in [Scheme::Ed25519, Scheme::Hybrid] {
            let (_, a) = pair(s);
            let (b, _) = pair(s);
            assert!(matches!(
                a.verify(b"m", &b.sign(b"m").unwrap(), s),
                Err(PackError::Signature(_))
            ));
        }
    }

    #[test]
    fn key_files_round_trip() {
        for s in [Scheme::Ed25519, Scheme::Hybrid] {
            let k = SignKey::generate(s).unwrap();
            let text = k.to_key_file();
            let k2 = SignKey::from_key_file(text.as_bytes()).unwrap();
            assert_eq!(*k2.to_key_file(), *text);
            assert_eq!(k2.scheme(), s);
            let vt = k.verify_key().to_key_file();
            let v2 = VerifyKey::from_key_file(vt.as_bytes()).unwrap();
            assert_eq!(v2.to_key_file(), vt);
            assert!(v2.verify(b"m", &k2.sign(b"m").unwrap(), s).is_ok());
            let crlf = text.replace('\n', "\r\n");
            let k3 = SignKey::from_key_file(crlf.as_bytes()).unwrap();
            assert_eq!(*k3.to_key_file(), *text);
            assert!(VerifyKey::from_key_file(vt.trim_end().as_bytes()).is_ok());
            assert!(vt.len() < MAX_SIGN_KEY_FILE_BYTES);
        }
        let classic = SignKey::generate(Scheme::Ed25519).unwrap().to_key_file();
        assert_eq!(classic.len(), 65, "classic format unchanged");
    }

    #[test]
    fn bad_key_files_refused() {
        for text in [
            &b""[..],
            b"abc",
            &[b'a'; 63],
            &[b'a'; 65],
            &[b'g'; 64],
            &[b'0'; 64],
            b"  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(SignKey::from_key_file(text).is_err());
            assert!(VerifyKey::from_key_file(text).is_err());
        }
        let k = SignKey::generate(Scheme::Hybrid).unwrap();
        let sk = k.to_key_file().to_string();
        let vk = k.verify_key().to_key_file();
        let ed_line = sk.lines().nth(1).unwrap().to_string();
        let pq_line = sk.lines().nth(2).unwrap().to_string();
        let zeros = "0".repeat(64);
        for bad in [
            sk.replacen("sign-key v1", "sign-key v2", 1),
            sk.replacen("sign-key", "verify-key", 1),
            sk.replacen("ed25519 ", "ed25519  ", 1),
            sk.replacen("ml-dsa-65 ", "ml-dsa-87 ", 1),
            format!("{SIGN_HEADER}\n{pq_line}\n{ed_line}\n"), // wrong order
            format!("{SIGN_HEADER}\n{ed_line}\n"),            // missing line
            format!("{sk}\n"),                                // blank line after
            format!("{sk}extra\n"),                           // extra line
            format!("{SIGN_HEADER}\r{ed_line}\n{pq_line}\n"), // lone CR
            format!("{}\n", &sk[..sk.len() - 3]),             // short seed
            format!("{SIGN_HEADER}\ned25519 {zeros}\n{pq_line}\n"),
            format!("{SIGN_HEADER}\n{ed_line}\nml-dsa-65 {zeros}\n"),
            format!("{SIGN_HEADER}\n{ed_line}\nml-dsa-65 {}\n", "g".repeat(64)),
        ] {
            assert!(SignKey::from_key_file(bad.as_bytes()).is_err(), "{bad:?}");
        }
        for bad in [
            vk.replacen("verify-key", "sign-key", 1),
            format!("{}\n", &vk[..vk.len() - 3]),
            format!("{}00\n", vk.trim_end()),
            sk.clone(), // a private file is not a public file
        ] {
            assert!(VerifyKey::from_key_file(bad.as_bytes()).is_err());
        }
        assert!(SignKey::from_key_file(vk.as_bytes()).is_err());
    }

    #[test]
    fn weak_verify_key_refused() {
        // The identity point (small order): every signature trick works on it.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let text = format!("{}\n", hex(&identity));
        assert!(VerifyKey::from_key_file(text.as_bytes()).is_err());
        let vk = SignKey::generate(Scheme::Hybrid)
            .unwrap()
            .verify_key()
            .to_key_file();
        let ed = vk.lines().nth(1).unwrap().to_string();
        let weak = vk.replacen(&ed, &format!("ed25519 {}", hex(&identity)), 1);
        assert!(VerifyKey::from_key_file(weak.as_bytes()).is_err());
    }
}
