//! Shared PHP↔core boundary helpers (binary strings, wire encoding).

use ext_php_rs::exception::PhpException;
use xhsm_core::codec;
use xhsm_core::error::Error;
use xhsm_core::format::{Format as CoreFormat, WireEncoding};
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};
use xhsm_core::Result as CoreResult;

use crate::exception::map_err;

/// PHP binary string from raw bytes (may contain NUL).
pub fn bytes_to_php_binary(bytes: Vec<u8>) -> String {
    // SAFETY: PHP strings are byte-oriented; UTF-8 validity is not required.
    unsafe { String::from_utf8_unchecked(bytes) }
}

pub fn encode_wire(sig: &[u8], format: CoreFormat) -> CoreResult<String> {
    match format.wire_encoding() {
        WireEncoding::Hex => Ok(codec::hex_encode(sig)),
        WireEncoding::Base64 => Ok(codec::base64_encode(sig)),
        WireEncoding::Base64Url | WireEncoding::Binary => Err(Error::unsupported(
            "wire Base64Url/Binary not yet implemented",
        )),
    }
}

pub fn decode_wire(sig: &str, format: CoreFormat) -> CoreResult<Vec<u8>> {
    match format.wire_encoding() {
        WireEncoding::Hex => codec::hex_decode(sig),
        WireEncoding::Base64 => codec::base64_decode(sig),
        WireEncoding::Base64Url | WireEncoding::Binary => Err(Error::unsupported(
            "wire Base64Url/Binary not yet implemented",
        )),
    }
}

pub fn sm2_sk_from_hex(hex: &str) -> CoreResult<Sm2PrivateKey> {
    Sm2PrivateKey::from_hex(hex)
}

pub fn sm2_pk_from_hex(hex: &str) -> CoreResult<Sm2PublicKey> {
    Sm2PublicKey::from_hex(hex)
}

pub fn sm4_key_from_hex(hex: &str) -> CoreResult<Sm4Key> {
    Sm4Key::from_hex(hex)
}

pub fn sm2_sk_hex(hex: &str) -> Result<Sm2PrivateKey, PhpException> {
    sm2_sk_from_hex(hex).map_err(map_err)
}

pub fn sm2_pk_hex(hex: &str) -> Result<Sm2PublicKey, PhpException> {
    sm2_pk_from_hex(hex).map_err(map_err)
}

pub fn sm4_key_hex(hex: &str) -> Result<Sm4Key, PhpException> {
    sm4_key_from_hex(hex).map_err(map_err)
}
