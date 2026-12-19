use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::codec;

use crate::exception::{guard, map_err};
use crate::util::bytes_to_php_binary;

#[php_class]
#[php(name = "Xhsm\\Codec")]
#[derive(Default)]
pub struct Codec;

#[php_impl]
impl Codec {
    #[php(name = "hexEncode")]
    pub fn hex_encode(data: String) -> Result<String, PhpException> {
        guard(|| Ok(codec::hex_encode(data.as_bytes())))
    }

    #[php(name = "hexDecode")]
    pub fn hex_decode(hex: String) -> Result<String, PhpException> {
        // Returns binary string (may contain NUL bytes) — Binary-first.
        guard(|| {
            let bytes = codec::hex_decode(&hex).map_err(map_err)?;
            Ok(bytes_to_php_binary(bytes))
        })
    }

    #[php(name = "base64Encode")]
    pub fn base64_encode(data: String) -> Result<String, PhpException> {
        guard(|| Ok(codec::base64_encode(data.as_bytes())))
    }

    #[php(name = "base64Decode")]
    pub fn base64_decode(data: String) -> Result<String, PhpException> {
        guard(|| {
            let bytes = codec::base64_decode(&data).map_err(map_err)?;
            Ok(bytes_to_php_binary(bytes))
        })
    }
}
