//! Hex / Base64 / Base64URL codecs. Core crypto APIs are binary; encoding is explicit.

use crate::error::{Error, Result};
use crate::format::WireEncoding;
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

/// Encode bytes as Base64URL without padding (RFC 4648 §5).
pub fn base64url_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Decode Base64URL (padding optional).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .map_err(|_| Error::decode("invalid base64url encoding"))
}

/// Wire encode result: text encodings are UTF-8 strings; Binary is raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireBytes {
    /// Hex / Base64 / Base64URL textual form.
    Text(String),
    /// Raw payload for [`WireEncoding::Binary`].
    Raw(Vec<u8>),
}

impl WireBytes {
    /// Lossy view as `&str` for text forms; Binary is **not** UTF-8-safe — prefer [`Self::into_vec`].
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            Self::Raw(_) => None,
        }
    }

    /// Consume into a byte vector (UTF-8 bytes for text forms).
    pub fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Text(s) => s.into_bytes(),
            Self::Raw(v) => v,
        }
    }
}

/// Encode raw bytes for a wire encoding.
pub fn encode_wire(data: &[u8], wire: WireEncoding) -> WireBytes {
    match wire {
        WireEncoding::Hex => WireBytes::Text(hex_encode(data)),
        WireEncoding::Base64 => WireBytes::Text(base64_encode(data)),
        WireEncoding::Base64Url => WireBytes::Text(base64url_encode(data)),
        WireEncoding::Binary => WireBytes::Raw(data.to_vec()),
    }
}

/// Decode a wire-encoded UTF-8 text form (Hex / Base64 / Base64Url).
pub fn decode_wire_str(input: &str, wire: WireEncoding) -> Result<Vec<u8>> {
    match wire {
        WireEncoding::Hex => hex_decode(input),
        WireEncoding::Base64 => base64_decode(input),
        WireEncoding::Base64Url => base64url_decode(input),
        WireEncoding::Binary => Ok(input.as_bytes().to_vec()),
    }
}

/// Decode wire bytes. For text encodings, `input` must be UTF-8 of the text form;
/// for [`WireEncoding::Binary`], `input` is the raw payload.
pub fn decode_wire(input: &[u8], wire: WireEncoding) -> Result<Vec<u8>> {
    match wire {
        WireEncoding::Binary => Ok(input.to_vec()),
        WireEncoding::Hex | WireEncoding::Base64 | WireEncoding::Base64Url => {
            let s = std::str::from_utf8(input)
                .map_err(|_| Error::invalid_format("wire text encoding is not valid UTF-8"))?;
            decode_wire_str(s, wire)
        }
    }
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

    #[test]
    fn base64url_roundtrip_no_pad() {
        let raw = b"\x00\xff>+/";
        let enc = base64url_encode(raw);
        assert!(!enc.contains('+') && !enc.contains('/') && !enc.contains('='));
        assert_eq!(base64url_decode(&enc).unwrap(), raw);
    }

    #[test]
    fn wire_binary_preserves_bytes() {
        let raw = b"\x00bin\xff";
        let enc = encode_wire(raw, WireEncoding::Binary);
        assert_eq!(enc.into_vec(), raw);
        let ascii = b"bin-only";
        assert_eq!(
            decode_wire(
                &encode_wire(ascii, WireEncoding::Binary).into_vec(),
                WireEncoding::Binary
            )
            .unwrap(),
            ascii
        );
    }

    #[test]
    fn wire_text_encodings() {
        let raw = b"payload";
        for w in [
            WireEncoding::Hex,
            WireEncoding::Base64,
            WireEncoding::Base64Url,
        ] {
            let enc = encode_wire(raw, w);
            let text = enc.as_text().expect("text wire");
            assert_eq!(decode_wire(text.as_bytes(), w).unwrap(), raw);
            assert_eq!(decode_wire_str(text, w).unwrap(), raw);
        }
    }
}
