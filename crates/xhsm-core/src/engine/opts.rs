//! Shared option bags for [`crate::engine`] traits (R14).

use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};
use crate::sm2::{DEFAULT_SIGN_POLICY, DEFAULT_USER_ID, DEFAULT_VERIFY_POLICY};

/// SM2 sign / verify options (user id × encoding × policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sm2SignOpts<'a> {
    pub user_id: &'a str,
    pub encoding: SigEncoding,
    pub policy: Sm2SigPolicy,
}

impl Default for Sm2SignOpts<'static> {
    fn default() -> Self {
        Self::sign_defaults()
    }
}

impl Sm2SignOpts<'static> {
    /// Defaults for new signatures: default user id, DER, LowS.
    pub const fn sign_defaults() -> Self {
        Self {
            user_id: DEFAULT_USER_ID,
            encoding: SigEncoding::Der,
            policy: DEFAULT_SIGN_POLICY,
        }
    }

    /// Defaults for verify: default user id, DER, LowS.
    pub const fn verify_defaults() -> Self {
        Self {
            user_id: DEFAULT_USER_ID,
            encoding: SigEncoding::Der,
            policy: DEFAULT_VERIFY_POLICY,
        }
    }
}

/// SM2-PKE encrypt options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sm2EncryptOpts {
    pub mode: Sm2CipherMode,
    /// When true, prepend `0x04` to a canonical 64-byte C1 ciphertext (GmSSL peers).
    pub uncompressed_c1_prefix: bool,
}

impl Default for Sm2EncryptOpts {
    fn default() -> Self {
        Self {
            mode: Sm2CipherMode::C1C3C2,
            uncompressed_c1_prefix: false,
        }
    }
}
