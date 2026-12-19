use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::sm3;

use crate::exception::{guard, map_err};
use crate::sm3_hasher::Sm3Hasher;

#[php_class]
#[php(name = "Xhsm\\Sm3")]
#[derive(Default)]
pub struct Sm3;

#[php_impl]
impl Sm3 {
    /// Hash binary `$data` → lowercase hex digest.
    pub fn hash(data: String) -> Result<String, PhpException> {
        guard(|| Ok(sm3::hash_hex(data.as_bytes())))
    }

    /// HMAC-SM3; `$key` and `$data` are binary → hex.
    pub fn hmac(key: String, data: String) -> Result<String, PhpException> {
        guard(|| sm3::hmac_hex(key.as_bytes(), data.as_bytes()).map_err(map_err))
    }

    /// Create an incremental SM3 hasher (`update` + `digest`).
    pub fn hasher() -> Sm3Hasher {
        Sm3Hasher::new()
    }
}
