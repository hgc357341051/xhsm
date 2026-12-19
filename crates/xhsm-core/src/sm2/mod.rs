//! SM2 keygen / sign / verify / PKE.
//!
//! Default backend (`engine-libsm`): encrypt/decrypt are implemented here
//! (byte-wise XOR + C3 check) on top of libsm's ECC.
//!
//! Alternate (`--no-default-features --features engine-rustcrypto`): free
//! functions thin-wrap [`crate::engine::RustCryptoSm2Engine`] (no libsm link).
//!
//! Sign/verify are **opts-first**: prefer [`sign_with_opts`] / [`verify_with_opts`]
//! (and batch variants). Short [`sign`] / [`verify`] / [`sign_many`] / [`verify_many`]
//! keep DER×LowS defaults (encoding-only knobs).

mod keygen;
mod opts;
pub(crate) mod wire;

#[cfg(feature = "engine-libsm")]
mod pke;
#[cfg(feature = "engine-libsm")]
mod sign;

#[cfg(all(feature = "engine-rustcrypto", not(feature = "engine-libsm")))]
mod free_rc;

#[cfg(all(test, feature = "engine-libsm"))]
mod tests;

/// Soft cap on batch length (DoS hygiene; one-shot bodies are already capped).
pub const MAX_BATCH: usize = 10_000;

pub use keygen::KeyPair;
pub use opts::{
    Sm2EncryptOpts, Sm2SignOpts, DEFAULT_SIGN_POLICY, DEFAULT_USER_ID, DEFAULT_VERIFY_POLICY,
};
pub use wire::{MAX_CIPHERTEXT, MAX_PLAINTEXT};

/// Max message body for SM2 sign / verify (DoS bound; same as PKE plaintext).
pub const MAX_SIGN_MESSAGE: usize = MAX_PLAINTEXT;

#[cfg(feature = "engine-libsm")]
pub use keygen::generate_keypair;
#[cfg(feature = "engine-libsm")]
pub use pke::{decrypt, encrypt, encrypt_with_opts};
#[cfg(feature = "engine-libsm")]
pub use sign::{
    sign, sign_many, sign_many_with_opts, sign_with_opts, verify, verify_many,
    verify_many_with_opts, verify_with_opts,
};

#[cfg(all(feature = "engine-rustcrypto", not(feature = "engine-libsm")))]
pub use free_rc::{
    decrypt, encrypt, encrypt_with_opts, generate_keypair, sign, sign_many, sign_many_with_opts,
    sign_with_opts, verify, verify_many, verify_many_with_opts, verify_with_opts,
};
