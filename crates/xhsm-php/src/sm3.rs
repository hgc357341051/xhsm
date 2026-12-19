use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::codec;
use xhsm_core::engine::{DefaultSm3Engine, Sm3Engine};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::sm3_hasher::Sm3Hasher;

const ENGINE: DefaultSm3Engine = DefaultSm3Engine;

#[php_class]
#[php(name = "Xhsm\\Sm3")]
#[derive(Default)]
pub struct Sm3;

#[php_impl]
impl Sm3 {
    /// Hash binary `$data` → lowercase hex digest.
    pub fn hash(data: PhpBytes) -> Result<String, PhpException> {
        guard(|| {
            let dig = ENGINE.hash(data.as_slice()).map_err(map_err)?;
            Ok(codec::hex_encode(&dig))
        })
    }

    /// HMAC-SM3; `$key` and `$data` are binary → hex.
    pub fn hmac(key: PhpBytes, data: PhpBytes) -> Result<String, PhpException> {
        guard(|| {
            let tag = ENGINE
                .hmac(key.as_slice(), data.as_slice())
                .map_err(map_err)?;
            Ok(codec::hex_encode(&tag))
        })
    }

    /// Constant-time HMAC-SM3 verify.
    ///
    /// `$tag` may be raw 32 bytes or a 64-char hex digest from [`Self::hmac`].
    /// Wrong shape / bad hex / UTF-8 → `false` (no exception oracle on attacker tags).
    #[php(name = "hmacVerify")]
    pub fn hmac_verify(key: PhpBytes, data: PhpBytes, tag: PhpBytes) -> Result<bool, PhpException> {
        guard(|| {
            let raw = match tag.as_slice() {
                t if t.len() == 32 => t.to_vec(),
                t if t.len() == 64 => {
                    // Hex digest from Sm3::hmac — decode then compare.
                    // Shape/decode failures → false (blur; do not throw on tag bytes).
                    let Some(s) = std::str::from_utf8(t).ok() else {
                        return Ok(false);
                    };
                    match codec::hex_decode(s) {
                        Ok(bytes) if bytes.len() == 32 => bytes,
                        _ => return Ok(false),
                    }
                }
                _ => return Ok(false),
            };
            ENGINE
                .hmac_verify(key.as_slice(), data.as_slice(), &raw)
                .map_err(map_err)
        })
    }

    /// Create an incremental SM3 hasher (`update` + `digest`).
    pub fn hasher() -> Sm3Hasher {
        Sm3Hasher::from_core(ENGINE.hasher())
    }
}
