use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::codec;

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};

#[php_class]
#[php(name = "Xhsm\\Codec")]
#[derive(Default)]
pub struct Codec;

#[php_impl]
impl Codec {
    #[php(name = "hexEncode")]
    pub fn hex_encode(data: PhpBytes) -> Result<String, PhpException> {
        guard(|| Ok(codec::hex_encode(data.as_slice())))
    }

    #[php(name = "hexDecode")]
    pub fn hex_decode(hex: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let bytes = codec::hex_decode(&hex).map_err(map_err)?;
            Ok(PhpBytes(bytes))
        })
    }

    #[php(name = "base64Encode")]
    pub fn base64_encode(data: PhpBytes) -> Result<String, PhpException> {
        guard(|| Ok(codec::base64_encode(data.as_slice())))
    }

    #[php(name = "base64Decode")]
    pub fn base64_decode(data: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let bytes = codec::base64_decode(&data).map_err(map_err)?;
            Ok(PhpBytes(bytes))
        })
    }

    /// Base64URL encode (no padding) — matches `Wire::BASE64_URL` ciphertext/sig wire.
    #[php(name = "base64UrlEncode")]
    pub fn base64_url_encode(data: PhpBytes) -> Result<String, PhpException> {
        guard(|| Ok(codec::base64url_encode(data.as_slice())))
    }

    /// Base64URL decode (padding optional, matches core).
    #[php(name = "base64UrlDecode")]
    pub fn base64_url_decode(data: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let bytes = codec::base64url_decode(&data).map_err(map_err)?;
            Ok(PhpBytes(bytes))
        })
    }
}
