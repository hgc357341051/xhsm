//! Shared option bags for SM2 free functions and [`crate::engine::Sm2Engine`].

use crate::format::{SigEncoding, Sm2CipherMode, Sm2SigPolicy};

/// Default SM2 user id (GM/T interoperable default).
pub const DEFAULT_USER_ID: &str = "1234567812345678";

/// Default policy for new signatures: emit low-s to reduce malleability.
pub const DEFAULT_SIGN_POLICY: Sm2SigPolicy = Sm2SigPolicy::LowS;
/// Default verify policy: low-s (v1; use `Permissive` for legacy high-s peers).
pub const DEFAULT_VERIFY_POLICY: Sm2SigPolicy = Sm2SigPolicy::LowS;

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
