//! SM2 keygen / sign / verify / PKE.
//!
//! Encrypt/decrypt are implemented here (byte-wise XOR + C3 check) on top of
//! libsm's ECC, fixing smcrypto Critical bugs: short-ct panic, missing C3,
//! BigUint leading-zero plaintext loss, and unvalidated keys.

mod keygen;
mod pke;
mod sign;

#[cfg(test)]
mod tests;

pub use keygen::{generate_keypair, KeyPair};
pub use pke::{decrypt, decrypt_auto, encrypt, with_uncompressed_c1_prefix};
pub use sign::{
    sign, sign_many, sign_many_with_id, sign_with_id, sign_with_id_and_policy, sign_with_policy,
    verify, verify_many, verify_many_with_id, verify_with_id, verify_with_id_and_policy,
    verify_with_policy, DEFAULT_SIGN_POLICY, DEFAULT_USER_ID, DEFAULT_VERIFY_POLICY,
};
