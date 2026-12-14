use std::fmt;

/// Every failure the packer reports. Decryption failures are deliberately one
/// variant with one message, so callers learn nothing about which part failed.
#[derive(Debug)]
pub enum PackError {
    Io(std::io::Error),
    Format(String),
    TooLarge(usize),
    Passphrase(String),
    DecryptFailed,
    Crypto(String),
    /// The pack is older than the newest release accepted (or its release
    /// can't be trusted).
    Rollback(String),
    /// A delta was given the wrong base, or no base.
    WrongBase(String),
    /// A signature is missing or does not verify against the trusted key.
    Signature(String),
    /// An update manifest is past its expiry (or the device clock can't be
    /// trusted to tell): a frozen, old manifest is never accepted.
    Expired(String),
    /// A/B install: no slot passes its check (or none is committed), so
    /// nothing may run.
    NoValidSlot(String),
}

/// Fixed exit codes, so a device can report exactly why an update failed.
/// Mirrored in src/strokepack/ExitCodes.ts; never renumber, only add.
pub const EXIT_USAGE: u8 = 2;

impl PackError {
    /// (exit code, stable name) for this failure.
    pub fn exit_code(&self) -> (u8, &'static str) {
        match self {
            PackError::Format(_) | PackError::DecryptFailed => (10, "auth_failed"),
            PackError::Passphrase(_) => (11, "key_missing"),
            PackError::Rollback(_) => (12, "rollback_refused"),
            PackError::WrongBase(_) => (13, "wrong_base"),
            PackError::TooLarge(_) => (14, "too_large"),
            PackError::Io(_) => (15, "io_error"),
            PackError::Signature(_) => (17, "signature_failed"),
            PackError::Expired(_) => (18, "manifest_expired"),
            PackError::NoValidSlot(_) => (19, "no_valid_slot"),
            PackError::Crypto(_) => (1, "internal"),
        }
    }
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackError::Io(e) => write!(f, "i/o error: {e}"),
            PackError::Format(m) => write!(f, "not a valid stroke pack: {m}"),
            PackError::TooLarge(n) => write!(f, "larger than the {n}-byte limit"),
            PackError::Passphrase(m) => write!(f, "passphrase: {m}"),
            PackError::DecryptFailed => write!(f, "wrong passphrase or damaged pack"),
            PackError::Crypto(m) => write!(f, "crypto error: {m}"),
            PackError::Rollback(m) => write!(f, "rollback refused: {m}"),
            PackError::WrongBase(m) => write!(f, "wrong base: {m}"),
            PackError::Signature(m) => write!(f, "signature: {m}"),
            PackError::Expired(m) => write!(f, "expired: {m}"),
            PackError::NoValidSlot(m) => write!(f, "no valid slot: {m}"),
        }
    }
}

impl std::error::Error for PackError {}

impl From<std::io::Error> for PackError {
    fn from(e: std::io::Error) -> Self {
        PackError::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_fixed_and_distinct() {
        let all = [
            (PackError::Format("x".into()), 10, "auth_failed"),
            (PackError::DecryptFailed, 10, "auth_failed"),
            (PackError::Passphrase("x".into()), 11, "key_missing"),
            (PackError::Rollback("x".into()), 12, "rollback_refused"),
            (PackError::WrongBase("x".into()), 13, "wrong_base"),
            (PackError::TooLarge(1), 14, "too_large"),
            (PackError::Io(std::io::Error::other("x")), 15, "io_error"),
            (PackError::Signature("x".into()), 17, "signature_failed"),
            (PackError::Expired("x".into()), 18, "manifest_expired"),
            (PackError::NoValidSlot("x".into()), 19, "no_valid_slot"),
            (PackError::Crypto("x".into()), 1, "internal"),
        ];
        for (e, code, name) in &all {
            assert_eq!(e.exit_code(), (*code, *name), "{e}");
            assert_ne!(e.exit_code().0, 0, "a failure never exits 0");
            assert_ne!(e.exit_code().0, EXIT_USAGE, "usage keeps its own code");
        }
    }

    #[test]
    fn wrong_key_and_tampering_share_one_code() {
        // Deliberate: an attacker must not learn which one happened.
        assert_eq!(PackError::DecryptFailed.exit_code().1, "auth_failed");
        assert_eq!(
            PackError::DecryptFailed.to_string(),
            "wrong passphrase or damaged pack"
        );
    }
}
