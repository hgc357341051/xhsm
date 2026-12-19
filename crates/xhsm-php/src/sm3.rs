use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::sm3;

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::sm3_hasher::Sm3Hasher;

#[php_class]
#[php(name = "Xhsm\\Sm3")]
#[derive(Default)]
pub struct Sm3;

#[php_impl]
impl Sm3 {
    /// Hash binary `$data` → lowercase hex digest.
    pub fn hash(data: PhpBytes) -> Result<String, PhpException> {
        guard(|| Ok(sm3::hash_hex(data.as_slice())))
    }

    /// HMAC-SM3; `$key` and `$data` are binary → hex.
    pub fn hmac(key: PhpBytes, data: PhpBytes) -> Result<String, PhpException> {
        guard(|| sm3::hmac_hex(key.as_slice(), data.as_slice()).map_err(map_err))
    }

    /// Create an incremental SM3 hasher (`update` + `digest`).
    pub fn hasher() -> Sm3Hasher {
        Sm3Hasher::new()
    }
}
