//! The cipher suites. Ids 1 and 2 belong to format version 2.

/// AES-256-CTR with HKDF and HMAC over one of two hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    Sha384,
    Sha512,
}

impl Suite {
    pub const ALL: [Suite; 2] = [Suite::Sha384, Suite::Sha512];

    pub fn id(self) -> u8 {
        match self {
            Self::Sha384 => 3,
            Self::Sha512 => 4,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha384 => "aes-256-ctr-sha384",
            Self::Sha512 => "aes-256-ctr-sha512",
        }
    }

    /// The full HMAC output, never truncated; also the MAC key length.
    pub fn tag_bytes(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }
}
