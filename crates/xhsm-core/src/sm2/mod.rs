//! SM2 keygen / sign / verify / PKE.
//!
//! Encrypt/decrypt are implemented here (byte-wise XOR + C3 check) on top of
//! libsm's ECC, fixing smcrypto Critical bugs: short-ct panic, missing C3,
//! BigUint leading-zero plaintext loss, and unvalidated keys.
//!
//! Sign/verify are **opts-first**: prefer [`sign_with_opts`] / [`verify_with_opts`]
//! (and batch variants). Short [`sign`] / [`verify`] keep DER×LowS defaults.

mod keygen;
mod opts;
mod pke;
mod sign;

#[cfg(test)]
mod tests;

pub use keygen::{generate_keypair, KeyPair};
pub use opts::{
    Sm2EncryptOpts, Sm2SignOpts, DEFAULT_SIGN_POLICY, DEFAULT_USER_ID, DEFAULT_VERIFY_POLICY,
};
#[allow(deprecated)]
pub use pke::decrypt_auto;
pub use pke::{
    decrypt, encrypt, encrypt_with_opts, with_uncompressed_c1_prefix, MAX_CIPHERTEXT, MAX_PLAINTEXT,
};
pub use sign::{
    sign, sign_many, sign_many_with_opts, sign_with_opts, verify, verify_many,
    verify_many_with_opts, verify_with_opts,
};
