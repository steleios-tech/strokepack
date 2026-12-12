//! Pack signatures: Ed25519, or hybrid Ed25519 + ML-DSA-65 (the default), or
//! hybrid Ed25519 + ML-DSA-87 (NIST category 5, for fleets that need it,
//! such as CNSA 2.0).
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
//!    the public key is 1952 bytes for ML-DSA-65 and 2592 for ML-DSA-87).
//!    The third line's label says which ML-DSA it is:
//!
//! ```text
//! strokepack sign-key v1        strokepack verify-key v1
//! ed25519 <64 hex seed>         ed25519 <64 hex public key>
//! ml-dsa-65 <64 hex seed>       ml-dsa-65 <3904 hex public key>
//!   (or ml-dsa-87 <64 hex seed>   ml-dsa-87 <5184 hex public key>)
//! ```
//!
//! Rules a device follows (fail closed; proved in `formal/Formal/Schemes.lean`):
//!  - hybrid key + pack of the same scheme: both signatures must verify;
//!  - hybrid key + any other scheme: refused. An Ed25519-only pack is a
//!    downgrade; an ML-DSA-65 pack is refused by an ML-DSA-87 key (a
//!    downgrade too), and an ML-DSA-87 pack by an ML-DSA-65 key (its
//!    ML-DSA half could not be checked);
//!  - Ed25519 key + hybrid pack (either level): the Ed25519 signature is
//!    checked, so devices can move to hybrid keys one at a time after the
//!    build server has.

use crate::cipher::random_bytes;
use crate::error::PackError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87};
use zeroize::{Zeroize, Zeroizing};

pub const ED25519_SIG_BYTES: usize = 64;
pub const ML_DSA_SIG_BYTES: usize = 3309;
pub const ML_DSA_PUBLIC_BYTES: usize = 1952;
pub const HYBRID_SIG_BYTES: usize = ED25519_SIG_BYTES + ML_DSA_SIG_BYTES;
pub const ML_DSA_87_SIG_BYTES: usize = 4627;
pub const ML_DSA_87_PUBLIC_BYTES: usize = 2592;
pub const HYBRID_87_SIG_BYTES: usize = ED25519_SIG_BYTES + ML_DSA_87_SIG_BYTES;
/// The longest signature of any scheme (for size limits).
pub const MAX_SIG_BYTES: usize = HYBRID_87_SIG_BYTES;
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
/// A hybrid verify key as raw bytes (trust roots): Ed25519 32 | ML-DSA-65 1952.
pub const HYBRID_PUBLIC_BYTES: usize = 32 + ML_DSA_PUBLIC_BYTES;
/// The same with ML-DSA-87: Ed25519 32 | ML-DSA-87 2592.
pub const HYBRID_87_PUBLIC_BYTES: usize = 32 + ML_DSA_87_PUBLIC_BYTES;
/// Largest signing or verify key file read (a hybrid public file is at most
/// ~5.3 KB).
pub const MAX_SIGN_KEY_FILE_BYTES: usize = 8192;

const SIGN_HEADER: &str = "strokepack sign-key v1";
const VERIFY_HEADER: &str = "strokepack verify-key v1";

/// Which signatures a pack carries, or a key makes or requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Ed25519,
    /// Ed25519 + ML-DSA-65 (NIST category 3): the default.
    Hybrid,
    /// Ed25519 + ML-DSA-87 (NIST category 5).
    Hybrid87,
}

impl Scheme {
    pub const ALL: [Scheme; 3] = [Scheme::Ed25519, Scheme::Hybrid, Scheme::Hybrid87];

    pub fn name(self) -> &'static str {
        match self {
            Scheme::Ed25519 => "ed25519",
            Scheme::Hybrid => "ed25519+ml-dsa-65",
            Scheme::Hybrid87 => "ed25519+ml-dsa-87",
        }
    }

    /// Every scheme's signature has a different length (64, 3373, 4691),
    /// so a length never fits two schemes.
    pub fn signature_bytes(self) -> usize {
        match self {
            Scheme::Ed25519 => ED25519_SIG_BYTES,
            Scheme::Hybrid => HYBRID_SIG_BYTES,
            Scheme::Hybrid87 => HYBRID_87_SIG_BYTES,
        }
    }

    pub fn is_hybrid(self) -> bool {
        self != Scheme::Ed25519
    }

    /// The hybrid scheme whose signature is `len` bytes long, if any.
    pub fn hybrid_from_signature_len(len: usize) -> Option<Scheme> {
        [Scheme::Hybrid, Scheme::Hybrid87]
            .into_iter()
            .find(|s| s.signature_bytes() == len)
    }

    /// The key-file label of the ML-DSA line.
    fn pq_label(self) -> Option<&'static str> {
        match self {
            Scheme::Ed25519 => None,
            Scheme::Hybrid => Some("ml-dsa-65"),
            Scheme::Hybrid87 => Some("ml-dsa-87"),
        }
    }

    /// Raw hybrid public key length (trust roots).
    pub fn hybrid_public_bytes(self) -> Option<usize> {
        match self {
            Scheme::Ed25519 => None,
            Scheme::Hybrid => Some(HYBRID_PUBLIC_BYTES),
            Scheme::Hybrid87 => Some(HYBRID_87_PUBLIC_BYTES),
        }
    }

    /// Whether a device holding a key of scheme `self` may accept a
    /// signature of scheme `signed`, given which halves verified. The rule
    /// modelled in `formal/Formal/Schemes.lean` (`accepts`).
    pub fn accepts(self, signed: Scheme, ed_ok: bool, pq_ok: bool) -> bool {
        match self {
            Scheme::Ed25519 => ed_ok,
            key => signed == key && ed_ok && pq_ok,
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
/// `ml-dsa-65 <hex>` or `ml-dsa-87 <hex>`, each line ending in LF or CRLF
/// (the last may have no ending). Returns the two hex fields and the scheme
/// the label names.
fn parse_labelled<'a>(
    text: &'a [u8],
    header: &str,
    what: &str,
) -> Result<(&'a [u8], &'a [u8], Scheme), PackError> {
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
    for scheme in [Scheme::Hybrid, Scheme::Hybrid87] {
        let label = scheme.pq_label().expect("hybrid");
        if let Some(pq) = lines[2]
            .strip_prefix(label.as_bytes())
            .and_then(|rest| rest.strip_prefix(b" "))
        {
            return Ok((ed, pq, scheme));
        }
    }
    Err(bad())
}

fn is_labelled(text: &[u8]) -> bool {
    text.starts_with(b"strokepack ")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An expanded ML-DSA signing key of either level.
enum PqExpanded {
    L65(Box<ExpandedSigningKey<MlDsa65>>),
    L87(Box<ExpandedSigningKey<MlDsa87>>),
}

/// An ML-DSA verify key of either level.
#[derive(Clone)]
enum PqVerify {
    L65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
    L87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
}

impl PqVerify {
    fn scheme(&self) -> Scheme {
        match self {
            PqVerify::L65(_) => Scheme::Hybrid,
            PqVerify::L87(_) => Scheme::Hybrid87,
        }
    }

    fn encode(&self) -> Vec<u8> {
        match self {
            PqVerify::L65(k) => k.encode().to_vec(),
            PqVerify::L87(k) => k.encode().to_vec(),
        }
    }

    /// Decodes raw public-key bytes for `scheme` (wrong length: `None`).
    fn decode(scheme: Scheme, bytes: &[u8]) -> Option<PqVerify> {
        match scheme {
            Scheme::Ed25519 => None,
            Scheme::Hybrid => EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
                .ok()
                .map(|e| PqVerify::L65(Box::new(ml_dsa::VerifyingKey::<MlDsa65>::decode(&e)))),
            Scheme::Hybrid87 => EncodedVerifyingKey::<MlDsa87>::try_from(bytes)
                .ok()
                .map(|e| PqVerify::L87(Box::new(ml_dsa::VerifyingKey::<MlDsa87>::decode(&e)))),
        }
    }

    /// Decodes and checks a raw ML-DSA signature with `context`. A signature
    /// of the wrong length or encoding never verifies.
    fn verify(&self, message: &[u8], context: &[u8], sig: &[u8]) -> bool {
        match self {
            PqVerify::L65(k) => EncodedSignature::<MlDsa65>::try_from(sig)
                .ok()
                .and_then(|enc| ml_dsa::Signature::<MlDsa65>::decode(&enc))
                .is_some_and(|s| k.verify_with_context(message, context, &s)),
            PqVerify::L87(k) => EncodedSignature::<MlDsa87>::try_from(sig)
                .ok()
                .and_then(|enc| ml_dsa::Signature::<MlDsa87>::decode(&enc))
                .is_some_and(|s| k.verify_with_context(message, context, &s)),
        }
    }
}

/// The ML-DSA half of a private key. The expanded key wipes itself on drop
/// (ml-dsa's "zeroize" feature); the seed copy is wiped here.
struct PqSigner {
    seed: B32,
    key: PqExpanded,
}

impl PqSigner {
    fn scheme(&self) -> Scheme {
        match self.key {
            PqExpanded::L65(_) => Scheme::Hybrid,
            PqExpanded::L87(_) => Scheme::Hybrid87,
        }
    }

    fn verify_key(&self) -> PqVerify {
        match &self.key {
            PqExpanded::L65(k) => PqVerify::L65(Box::new(k.verifying_key())),
            PqExpanded::L87(k) => PqVerify::L87(Box::new(k.verifying_key())),
        }
    }

    /// Hedged (randomized) FIPS 204 signing with `context`.
    fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, PackError> {
        let fail = |_| PackError::Signature("ML-DSA signing failed".into());
        Ok(match &self.key {
            PqExpanded::L65(k) => k
                .sign_randomized(message, context, &mut SysRng)
                .map_err(fail)?
                .encode()
                .to_vec(),
            PqExpanded::L87(k) => k
                .sign_randomized(message, context, &mut SysRng)
                .map_err(fail)?
                .encode()
                .to_vec(),
        })
    }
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
        let pq = if scheme.is_hybrid() {
            Some(Self::pq_from_seed(
                scheme,
                &Zeroizing::new(random_bytes::<32>()?),
            ))
        } else {
            None
        };
        Ok(SignKey { ed, pq })
    }

    fn pq_from_seed(scheme: Scheme, seed: &[u8; 32]) -> Box<PqSigner> {
        let seed = B32::from(*seed);
        let key = if scheme == Scheme::Hybrid87 {
            PqExpanded::L87(Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&seed)))
        } else {
            PqExpanded::L65(Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(&seed)))
        };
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
        let (ed_hex, pq_hex, scheme) = parse_labelled(text, SIGN_HEADER, WHAT)?;
        let mut ed = Zeroizing::new([0u8; 32]);
        decode_hex(ed_hex, ed.as_mut(), WHAT)?;
        let mut pq = Zeroizing::new([0u8; 32]);
        decode_hex(pq_hex, pq.as_mut(), WHAT)?;
        Ok(SignKey {
            ed: SigningKey::from_bytes(&ed),
            pq: Some(Self::pq_from_seed(scheme, &pq)),
        })
    }

    pub fn to_key_file(&self) -> Zeroizing<String> {
        Zeroizing::new(match &self.pq {
            None => format!("{}\n", hex(&self.ed.to_bytes())),
            Some(pq) => format!(
                "{SIGN_HEADER}\ned25519 {}\n{} {}\n",
                hex(&self.ed.to_bytes()),
                pq.scheme().pq_label().expect("hybrid"),
                hex(&pq.seed)
            ),
        })
    }

    pub fn scheme(&self) -> Scheme {
        self.pq.as_ref().map_or(Scheme::Ed25519, |p| p.scheme())
    }

    pub fn verify_key(&self) -> VerifyKey {
        VerifyKey {
            ed: self.ed.verifying_key(),
            pq: self.pq.as_ref().map(|p| p.verify_key()),
        }
    }

    /// The Ed25519 signature, then (hybrid) the ML-DSA signature, both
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
            out.extend_from_slice(&pq.sign(message, purpose.context())?);
        }
        Ok(out)
    }
}

/// The public key: safe to put on every device.
#[derive(Clone)]
pub struct VerifyKey {
    ed: VerifyingKey,
    pq: Option<PqVerify>,
}

impl VerifyKey {
    /// Refuses bytes that are not a valid curve point, and weak (small-order)
    /// Ed25519 keys, for which forged signatures would verify.
    pub fn from_key_file(text: &[u8]) -> Result<VerifyKey, PackError> {
        const WHAT: &str = "verify key file";
        let (ed_bytes, pq) = if is_labelled(text) {
            let (ed_hex, pq_hex, scheme) = parse_labelled(text, VERIFY_HEADER, WHAT)?;
            let mut ed = [0u8; 32];
            decode_hex(ed_hex, &mut ed, WHAT)?;
            let pq_len = scheme.hybrid_public_bytes().expect("hybrid") - 32;
            let mut pq = vec![0u8; pq_len];
            decode_hex(pq_hex, &mut pq, WHAT)?;
            let pq = PqVerify::decode(scheme, &pq)
                .ok_or_else(|| key_error(WHAT, "has a wrong-size ML-DSA key"))?;
            (ed, Some(pq))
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

    /// Raw bytes of a hybrid key (Ed25519 32 | ML-DSA 1952 or 2592); `None`
    /// for an Ed25519-only key, which trust roots don't take.
    pub fn to_hybrid_bytes(&self) -> Option<Vec<u8>> {
        self.pq.as_ref().map(|pq| {
            let mut out = Vec::with_capacity(HYBRID_87_PUBLIC_BYTES);
            out.extend_from_slice(self.ed.as_bytes());
            out.extend_from_slice(&pq.encode());
            out
        })
    }

    /// The reverse of `to_hybrid_bytes` for a key of `scheme`, with the same
    /// checks as a key file (valid point, not weak).
    pub fn from_hybrid_bytes(scheme: Scheme, bytes: &[u8]) -> Result<VerifyKey, PackError> {
        const WHAT: &str = "trust root key";
        if scheme.hybrid_public_bytes() != Some(bytes.len()) {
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
        let pq = PqVerify::decode(scheme, pq_bytes)
            .ok_or_else(|| key_error(WHAT, "has a wrong-size ML-DSA key"))?;
        Ok(VerifyKey { ed, pq: Some(pq) })
    }

    pub fn to_key_file(&self) -> String {
        match &self.pq {
            None => format!("{}\n", hex(self.ed.as_bytes())),
            Some(pq) => format!(
                "{VERIFY_HEADER}\ned25519 {}\n{} {}\n",
                hex(self.ed.as_bytes()),
                pq.scheme().pq_label().expect("hybrid"),
                hex(&pq.encode())
            ),
        }
    }

    /// What this key requires: a hybrid key accepts only its own scheme.
    pub fn scheme(&self) -> Scheme {
        self.pq.as_ref().map_or(Scheme::Ed25519, PqVerify::scheme)
    }

    /// Checks `signature`, made with `pack_scheme`, over `message`. Ed25519
    /// is verified strictly (no non-canonical or malleable signatures). With
    /// a hybrid key the pack must use the same scheme, both signatures are
    /// always checked, and both must pass.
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
        let what = match purpose {
            Purpose::Pack => "pack",
            Purpose::Manifest => "manifest",
            Purpose::MerkleRoot => "manifest root",
            Purpose::Root => "trust root",
        };
        let key_scheme = self.scheme();
        if key_scheme.is_hybrid() && pack_scheme != key_scheme {
            return Err(PackError::Signature(if pack_scheme == Scheme::Ed25519 {
                format!(
                    "{what} has only an Ed25519 signature, but this verify key requires {}",
                    key_scheme.name()
                )
            } else {
                format!(
                    "{what} is signed with {}, but this verify key requires {}",
                    pack_scheme.name(),
                    key_scheme.name()
                )
            }));
        }
        let (ed_sig, pq_sig) = signature.split_at(ED25519_SIG_BYTES);
        let ed_ok = <[u8; ED25519_SIG_BYTES]>::try_from(ed_sig).is_ok_and(|s| {
            self.ed
                .verify_strict(message, &Signature::from_bytes(&s))
                .is_ok()
        });
        let pq_ok = match &self.pq {
            None => true, // Ed25519 key: the ML-DSA part, if any, is not checked
            Some(pq) => pq.verify(message, purpose.context(), pq_sig),
        };
        if key_scheme.accepts(pack_scheme, ed_ok, pq_ok) {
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
    fn sign_and_verify_every_scheme() {
        for s in Scheme::ALL {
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
        for scheme in [Scheme::Hybrid, Scheme::Hybrid87] {
            let (k, v) = pair(scheme);
            let pq = k.pq.as_ref().unwrap();
            let other_use = pq.sign(b"m", b"some other use").unwrap();
            let no_context = pq.sign(b"m", b"").unwrap();
            for pq_sig in [&other_use, &no_context] {
                let mut sig = k.sign(b"m").unwrap()[..64].to_vec();
                sig.extend_from_slice(pq_sig);
                assert!(v.verify(b"m", &sig, scheme).is_err(), "{scheme:?}");
            }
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
        for s in Scheme::ALL {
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
        for s in Scheme::ALL {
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
            sk.replacen("ml-dsa-65 ", "ml-dsa-66 ", 1),
            sk.replacen("ml-dsa-65 ", "ml-dsa-65", 1),
            sk.replacen("ml-dsa-65 ", "ML-DSA-65 ", 1),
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
            // A level label that doesn't match the key's length.
            vk.replacen("ml-dsa-65 ", "ml-dsa-87 ", 1),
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

    #[test]
    fn ml_dsa_87_sizes_and_names() {
        assert_eq!(HYBRID_87_SIG_BYTES, 4691);
        assert_eq!(HYBRID_87_PUBLIC_BYTES, 2624);
        assert_eq!(MAX_SIG_BYTES, 4691);
        assert_eq!(Scheme::Hybrid87.name(), "ed25519+ml-dsa-87");
        let (k, v) = pair(Scheme::Hybrid87);
        assert_eq!(k.sign(b"m").unwrap().len(), HYBRID_87_SIG_BYTES);
        assert_eq!(
            (k.scheme(), v.scheme()),
            (Scheme::Hybrid87, Scheme::Hybrid87)
        );
        assert_eq!(v.to_hybrid_bytes().unwrap().len(), HYBRID_87_PUBLIC_BYTES);
        let vt = v.to_key_file();
        assert!(vt.contains("\nml-dsa-87 "), "{vt}");
        assert_eq!(
            vt.lines().nth(2).unwrap().len(),
            "ml-dsa-87 ".len() + 2 * 2592
        );
        assert!(k.to_key_file().contains("\nml-dsa-87 "));
    }

    #[test]
    fn signature_lengths_identify_the_scheme() {
        let lens: Vec<usize> = Scheme::ALL.iter().map(|s| s.signature_bytes()).collect();
        assert_eq!(lens, [64, 3373, 4691]);
        assert_eq!(
            Scheme::hybrid_from_signature_len(3373),
            Some(Scheme::Hybrid)
        );
        assert_eq!(
            Scheme::hybrid_from_signature_len(4691),
            Some(Scheme::Hybrid87)
        );
        for len in [0, 64, 3372, 3374, 4690, 4692] {
            assert_eq!(Scheme::hybrid_from_signature_len(len), None, "{len}");
        }
    }

    /// The acceptance rule, exhaustively; the same table is proved in
    /// formal/Formal/Schemes.lean (`accepts_iff`).
    #[test]
    fn acceptance_rule_truth_table() {
        for key in Scheme::ALL {
            for signed in Scheme::ALL {
                for ed in [false, true] {
                    for pq in [false, true] {
                        let want = match key {
                            Scheme::Ed25519 => ed,
                            _ => key == signed && ed && pq,
                        };
                        assert_eq!(
                            key.accepts(signed, ed, pq),
                            want,
                            "{key:?} {signed:?} {ed} {pq}"
                        );
                    }
                }
            }
        }
    }

    /// Every pairing of key scheme and signing scheme, with real keys that
    /// share the Ed25519 half: only the rule's pairs verify.
    #[test]
    fn cross_level_pairings() {
        let ed_seed = random_bytes::<32>().unwrap();
        let make = |scheme: Scheme| {
            let mut k = SignKey::generate(scheme).unwrap();
            k.ed = SigningKey::from_bytes(&ed_seed);
            k
        };
        for key_scheme in Scheme::ALL {
            let v = make(key_scheme).verify_key();
            for sign_scheme in Scheme::ALL {
                let sig = make(sign_scheme).sign(b"m").unwrap();
                let ok = v.verify(b"m", &sig, sign_scheme).is_ok();
                let want = match key_scheme {
                    Scheme::Ed25519 => true, // same Ed25519 key: the Ed25519 half verifies
                    // Same level but a different ML-DSA key: refused.
                    _ => false,
                };
                assert_eq!(ok, want, "key {key_scheme:?}, signed {sign_scheme:?}");
                if key_scheme.is_hybrid() && sign_scheme != key_scheme {
                    let err = v.verify(b"m", &sig, sign_scheme).unwrap_err().to_string();
                    assert!(
                        err.contains(&format!("requires {}", key_scheme.name())),
                        "{err}"
                    );
                }
            }
            // The matching key always verifies its own scheme.
            let k = make(key_scheme);
            assert!(
                k.verify_key()
                    .verify(b"m", &k.sign(b"m").unwrap(), key_scheme)
                    .is_ok()
            );
        }
    }

    #[test]
    fn a_signature_claimed_as_another_level_fails() {
        let (k65, v65) = pair(Scheme::Hybrid);
        let (k87, v87) = pair(Scheme::Hybrid87);
        let s65 = k65.sign(b"m").unwrap();
        let s87 = k87.sign(b"m").unwrap();
        // Wrong length for the claimed scheme.
        assert!(v65.verify(b"m", &s87, Scheme::Hybrid).is_err());
        assert!(v87.verify(b"m", &s65, Scheme::Hybrid87).is_err());
        // Padded or cut to the other length: the ML-DSA half doesn't decode.
        let mut padded = s65.clone();
        padded.resize(HYBRID_87_SIG_BYTES, 0);
        assert!(v87.verify(b"m", &padded, Scheme::Hybrid87).is_err());
        assert!(
            v65.verify(b"m", &s87[..HYBRID_SIG_BYTES], Scheme::Hybrid)
                .is_err()
        );
        // Flipping any byte of an ML-DSA-87 signature fails.
        for i in [0, 63, 64, 65, 3000, HYBRID_87_SIG_BYTES - 1] {
            let mut bad = s87.clone();
            bad[i] ^= 1;
            assert!(
                v87.verify(b"m", &bad, Scheme::Hybrid87).is_err(),
                "byte {i}"
            );
        }
    }

    #[test]
    fn trust_root_key_bytes_check_their_level() {
        let v87 = SignKey::generate(Scheme::Hybrid87).unwrap().verify_key();
        let v65 = SignKey::generate(Scheme::Hybrid).unwrap().verify_key();
        let b87 = v87.to_hybrid_bytes().unwrap();
        let b65 = v65.to_hybrid_bytes().unwrap();
        assert!(VerifyKey::from_hybrid_bytes(Scheme::Hybrid87, &b87).is_ok());
        assert!(VerifyKey::from_hybrid_bytes(Scheme::Hybrid, &b65).is_ok());
        assert!(VerifyKey::from_hybrid_bytes(Scheme::Hybrid, &b87).is_err());
        assert!(VerifyKey::from_hybrid_bytes(Scheme::Hybrid87, &b65).is_err());
        assert!(VerifyKey::from_hybrid_bytes(Scheme::Ed25519, &b65[..32]).is_err());
        assert!(
            VerifyKey::from_hybrid_bytes(Scheme::Hybrid87, &[0; HYBRID_87_PUBLIC_BYTES]).is_err()
        );
    }
}
