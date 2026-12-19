//! SM3 engine trait — default delegates to [`crate::sm3`].

use crate::sm3::{self, Hasher};
use crate::Result;

pub trait Sm3Engine {
    fn hash(&self, data: &[u8]) -> [u8; 32];
    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]>;
    fn hasher(&self) -> Hasher;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSm3Engine;

impl Sm3Engine for DefaultSm3Engine {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        sm3::hash(data)
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
        sm3::hmac(key, data)
    }

    fn hasher(&self) -> Hasher {
        Hasher::new()
    }
}
