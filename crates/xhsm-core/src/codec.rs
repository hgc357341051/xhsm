//! Hex / Base64 codecs. Core crypto APIs are binary; encoding is explicit.

use crate::error::{Error, Result};
use base64::Engine;

/// Encode bytes as lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

/// Decode hex (mixed case accepted). Odd length / non-hex → `InvalidFormat`.
/// Error messages never echo the input (no key leakage).
pub fn hex_decode(input: &str) -> Result<Vec<u8>> {
    hex::decode(input).map_err(|_| Error::invalid_format("invalid hex encoding"))
}

/// Encode bytes as standard Base64.
pub fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Strict Base64 decode (rejects illegal characters).
pub fn base64_decode(input: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|_| Error::decode("invalid base64 encoding"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let raw = b"\x00hello\xff";
        let h = hex_encode(raw);
        assert_eq!(h, "0068656c6c6fff");
        assert_eq!(hex_decode(&h).unwrap(), raw);
    }

    #[test]
    fn hex_rejects_odd_length() {
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn base64_strict() {
        assert!(base64_decode("!!!").is_err());
        let enc = base64_encode(b"xhsm");
        assert_eq!(base64_decode(&enc).unwrap(), b"xhsm");
    }
}
