//! Shared PHP↔core boundary helpers (binary strings, wire encoding).

use ext_php_rs::exception::PhpException;
use xhsm_core::codec::{self, WireBytes};
use xhsm_core::format::WireEncoding;
use xhsm_core::keys::{Sm2PrivateKey, Sm2PublicKey, Sm4Key};
use xhsm_core::Result as CoreResult;

use crate::bytes::PhpBytes;
use crate::exception::map_err;

/// Encode crypto output for a wire encoding → PHP binary-capable string.
pub fn encode_wire(data: &[u8], wire: WireEncoding) -> PhpBytes {
    match codec::encode_wire(data, wire) {
        WireBytes::Text(s) => PhpBytes(s.into_bytes()),
        WireBytes::Raw(v) => PhpBytes(v),
    }
}

/// Decode a PHP binary string according to wire encoding.
pub fn decode_wire(input: &[u8], wire: WireEncoding) -> CoreResult<Vec<u8>> {
    codec::decode_wire(input, wire)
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
