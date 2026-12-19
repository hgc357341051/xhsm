//! SM3 engine trait — default delegates to [`crate::sm3`].

use crate::sm3::{self, Hasher};
use crate::Result;

pub trait Sm3Engine {
    /// Hash with [`sm3::MAX_HASH_INPUT`] DoS gate.
    fn hash(&self, data: &[u8]) -> Result<[u8; 32]>;
    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]>;
    /// Constant-time HMAC-SM3 verify (raw 32-byte tag).
    fn hmac_verify(&self, key: &[u8], data: &[u8], tag: &[u8]) -> Result<bool> {
        sm3::hmac_verify(key, data, tag)
    }
    fn hasher(&self) -> Hasher;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSm3Engine;

impl Sm3Engine for DefaultSm3Engine {
    fn hash(&self, data: &[u8]) -> Result<[u8; 32]> {
        sm3::hash_checked(data)
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
        sm3::hmac(key, data)
    }

    fn hmac_verify(&self, key: &[u8], data: &[u8], tag: &[u8]) -> Result<bool> {
        sm3::hmac_verify(key, data, tag)
    }

    fn hasher(&self) -> Hasher {
        Hasher::new()
    }
}
