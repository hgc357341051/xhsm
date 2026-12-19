use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::codec;
use xhsm_core::engine::{DefaultSm3Engine, Sm3Engine};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::key_material::KeyMaterial;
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

    /// Hash binary `$data` → raw 32-byte digest.
    #[php(name = "hashBinary")]
    pub fn hash_binary(data: PhpBytes) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let dig = ENGINE.hash(data.as_slice()).map_err(map_err)?;
            Ok(PhpBytes(dig.to_vec()))
        })
    }

    /// HMAC-SM3; `$key` is key material (honors `xhsm.scrub_zend_strings`); `$data` binary → hex.
    pub fn hmac(key: KeyMaterial, data: PhpBytes) -> Result<String, PhpException> {
        guard(|| {
            let tag = ENGINE
                .hmac(key.as_slice(), data.as_slice())
                .map_err(map_err)?;
            Ok(codec::hex_encode(&tag))
        })
    }

    /// HMAC-SM3 → raw 32-byte tag. `$key` honors `xhsm.scrub_zend_strings`.
    #[php(name = "hmacBinary")]
    pub fn hmac_binary(key: KeyMaterial, data: PhpBytes) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let tag = ENGINE
                .hmac(key.as_slice(), data.as_slice())
                .map_err(map_err)?;
            Ok(PhpBytes(tag.to_vec()))
        })
    }

    /// Constant-time HMAC-SM3 verify.
    ///
    /// `$key` honors `xhsm.scrub_zend_strings`. `$tag` may be raw 32 bytes or a 64-char hex
    /// digest from [`Self::hmac`]. Wrong shape / bad hex / UTF-8 → `false` (no exception
    /// oracle on attacker tags).
    #[php(name = "hmacVerify")]
    pub fn hmac_verify(
        key: KeyMaterial,
        data: PhpBytes,
        tag: PhpBytes,
    ) -> Result<bool, PhpException> {
        guard(|| {
            let raw = match tag.as_slice() {
                t if t.len() == 32 => t.to_vec(),
                t if t.len() == 64 => {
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

    /// Create an incremental SM3 hasher (`update` + `digest` / `digestBinary`).
    pub fn hasher() -> Sm3Hasher {
        Sm3Hasher::from_core(ENGINE.hasher())
    }
}
