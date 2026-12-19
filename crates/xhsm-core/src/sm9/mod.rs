//! SM9 identity-based cryptography (GB/T 38635), feature-gated.
//!
//! Backend: [`libsmx`] — pure Rust, in-memory keys, `Result`-based (no tempfile,
//! no panic-as-API). Enabled only with Cargo feature `sm9` (default **off**).

mod keys;
mod ops;

#[cfg(test)]
mod tests;

pub use keys::{
    Sm9EncMasterPublicKey, Sm9MasterPrivateKey, Sm9SignMasterPublicKey, Sm9UserEncPrivateKey,
    Sm9UserSignPrivateKey,
};
pub use ops::{
    decrypt, encrypt, extract_enc_user_key, extract_sign_user_key, generate_enc_master_keypair,
    generate_sign_master_keypair, sign, verify, EncMasterKeyPair, SignMasterKeyPair,
    MAX_CIPHERTEXT, MAX_PLAINTEXT, SIGNATURE_LEN,
};

use crate::error::{Error, Result};

pub(crate) fn map_libsmx(err: libsmx::error::Error) -> Error {
    use libsmx::error::Error as E;
    match err {
        E::InvalidPrivateKey | E::ZeroScalar => Error::invalid_key("invalid SM9 private key"),
        E::InvalidPublicKey | E::NotOnCurve => Error::invalid_key("invalid SM9 public key"),
        E::InvalidSignature | E::Sm9VerifyFailed | E::VerifyFailed => {
            Error::invalid_format("invalid SM9 signature")
        }
        E::Sm9DecryptFailed | E::DecryptFailed | E::AuthTagMismatch => {
            Error::auth("SM9 decrypt failed")
        }
        E::InvalidInputLength | E::InvalidInput | E::IntegerOutOfRange => {
            Error::invalid_param("invalid SM9 input")
        }
        E::PointAtInfinity | E::KeyExchangeFailed => Error::internal("SM9 internal error"),
    }
}

/// Map libsmx errors on the **decrypt** path so ciphertext shape / C1 validity
/// cannot be oracled apart from MAC failure (then [`Error::blur_decrypt`]).
///
/// Attacker-controlled CT can yield `InvalidInputLength`, `NotOnCurve`, etc.;
/// those must not surface as `InvalidParam` / `InvalidKey` vs `Auth`.
pub(crate) fn map_libsmx_decrypt(err: libsmx::error::Error) -> Error {
    use libsmx::error::Error as E;
    match err {
        E::InvalidPublicKey | E::NotOnCurve | E::PointAtInfinity => {
            Error::decode("invalid SM9 ciphertext")
        }
        E::InvalidInputLength | E::InvalidInput | E::IntegerOutOfRange => {
            Error::decode("invalid SM9 ciphertext")
        }
        E::Sm9DecryptFailed | E::DecryptFailed | E::AuthTagMismatch => {
            Error::auth("SM9 decrypt failed")
        }
        other => map_libsmx(other),
    }
}

pub(crate) fn require_nonempty_id(id: &[u8]) -> Result<()> {
    if id.is_empty() {
        return Err(Error::invalid_param("SM9 identity must be non-empty"));
    }
    Ok(())
}
