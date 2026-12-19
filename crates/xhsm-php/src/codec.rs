use ext_php_rs::exception::PhpException;
use ext_php_rs::prelude::*;
use xhsm_core::codec;
use xhsm_core::format::{Sm4Mode, WireEncoding};

use crate::bytes::PhpBytes;
use crate::exception::{guard, map_err};
use crate::util::{decode_wire, encode_wire};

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

    /// Encode raw bytes with a `Wire` encoding (`HEX` / `BASE64` / `BASE64URL` / `BINARY`).
    #[php(name = "encodeWire")]
    pub fn encode_wire_php(data: PhpBytes, wire: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let w = WireEncoding::parse(&wire).map_err(map_err)?;
            Ok(encode_wire(data.as_slice(), w))
        })
    }

    /// Decode wire-encoded input → raw bytes.
    #[php(name = "decodeWire")]
    pub fn decode_wire_php(data: PhpBytes, wire: String) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let w = WireEncoding::parse(&wire).map_err(map_err)?;
            Ok(PhpBytes(decode_wire(data.as_slice(), w).map_err(map_err)?))
        })
    }

    /// Pack raw `IV ‖ ciphertext` (no wire encoding).
    #[php(name = "packIvCt")]
    pub fn pack_iv_ct(iv: PhpBytes, ciphertext: PhpBytes) -> Result<PhpBytes, PhpException> {
        guard(|| {
            let mut out = Vec::with_capacity(iv.as_slice().len() + ciphertext.as_slice().len());
            out.extend_from_slice(iv.as_slice());
            out.extend_from_slice(ciphertext.as_slice());
            Ok(PhpBytes(out))
        })
    }

    /// Unpack `IV ‖ ciphertext`. `$ivLenOrMode` = byte length as string (`"12"`) or mode (`GCM`/`CBC`/`CTR`/`ECB`).
    #[php(name = "unpackIvCt")]
    pub fn unpack_iv_ct(
        blob: PhpBytes,
        iv_len_or_mode: String,
    ) -> Result<Vec<PhpBytes>, PhpException> {
        guard(|| {
            let len = parse_iv_len(&iv_len_or_mode)?;
            let b = blob.as_slice();
            if b.len() < len {
                return Err(map_err(xhsm_core::Error::invalid_param(
                    "pack shorter than IV length",
                )));
            }
            Ok(vec![
                PhpBytes(b[..len].to_vec()),
                PhpBytes(b[len..].to_vec()),
            ])
        })
    }
}

fn parse_iv_len(spec: &str) -> Result<usize, PhpException> {
    let t = spec.trim();
    if let Ok(n) = t.parse::<usize>() {
        return Ok(n);
    }
    if let Ok(mode) = Sm4Mode::parse(t) {
        return Ok(mode.iv_len());
    }
    Err(map_err(xhsm_core::Error::invalid_param(
        "unpackIvCt ivLenOrMode must be an integer string or SM4 mode name",
    )))
}
