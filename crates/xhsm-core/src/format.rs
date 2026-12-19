//! Wire / signature / cipher mode enumerations (no free-form strings in core).

use crate::error::{Error, Result};

/// Signature wire encoding (replaces Signature/Scenario version names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// ASN.1 DER signature, hex-encoded at the PHP boundary.
    DerHex,
    /// RAW r||s (64 bytes), hex-encoded at the PHP boundary.
    RawHex,
    /// ASN.1 DER signature, Base64-encoded at the PHP boundary.
    DerBase64,
    /// RAW r||s, Base64-encoded at the PHP boundary.
    RawBase64,
}

impl Format {
    /// Compose orthogonal signature + wire encodings (v1 preferred).
    pub fn from_parts(sig: SigEncoding, wire: WireEncoding) -> Result<Self> {
        match (sig, wire) {
            (SigEncoding::Der, WireEncoding::Hex) => Ok(Self::DerHex),
            (SigEncoding::Raw, WireEncoding::Hex) => Ok(Self::RawHex),
            (SigEncoding::Der, WireEncoding::Base64) => Ok(Self::DerBase64),
            (SigEncoding::Raw, WireEncoding::Base64) => Ok(Self::RawBase64),
            (_, WireEncoding::Base64Url | WireEncoding::Binary) => Err(Error::unsupported(
                "wire Base64Url/Binary not yet implemented",
            )),
        }
    }

    /// Legacy combined tokens (`DER_HEX`, …). Prefer [`Self::from_parts`].
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "DER_HEX" | "der-hex" | "DER-HEX" => Ok(Self::DerHex),
            "RAW_HEX" | "raw-hex" | "RAW-HEX" => Ok(Self::RawHex),
            "DER_BASE64" | "der-base64" | "DER-BASE64" => Ok(Self::DerBase64),
            "RAW_BASE64" | "raw-base64" | "RAW-BASE64" => Ok(Self::RawBase64),
            _ => Err(Error::invalid_param("unsupported format")),
        }
    }

    pub const fn sig_encoding(self) -> SigEncoding {
        match self {
            Self::DerHex | Self::DerBase64 => SigEncoding::Der,
            Self::RawHex | Self::RawBase64 => SigEncoding::Raw,
        }
    }

    pub const fn wire_encoding(self) -> WireEncoding {
        match self {
            Self::DerHex | Self::RawHex => WireEncoding::Hex,
            Self::DerBase64 | Self::RawBase64 => WireEncoding::Base64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigEncoding {
    Der,
    Raw,
}

impl SigEncoding {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "DER" => Ok(Self::Der),
            "RAW" => Ok(Self::Raw),
            _ => Err(Error::invalid_param("unsupported signature encoding")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireEncoding {
    Hex,
    Base64,
    /// Reserved for v1.1+ (not yet exposed on the wire helpers).
    Base64Url,
    /// Reserved for v1.1+ raw zend_string returns.
    Binary,
}

impl WireEncoding {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "HEX" => Ok(Self::Hex),
            "BASE64" | "B64" => Ok(Self::Base64),
            "BASE64URL" | "B64URL" => Ok(Self::Base64Url),
            "BINARY" | "RAW_BYTES" => Ok(Self::Binary),
            _ => Err(Error::invalid_param("unsupported wire encoding")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sm2CipherMode {
    /// C1 (64B X||Y) || C3 (32B) || C2 — default.
    C1C3C2,
    /// C1 || C2 || C3.
    C1C2C3,
    /// ASN.1 SEQUENCE { x, y, hash, cipher }.
    Asn1,
}

impl Sm2CipherMode {
    /// Case-insensitive parse (`cBc` / `CBC` both accepted). Documented policy.
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "C1C3C2" => Ok(Self::C1C3C2),
            "C1C2C3" => Ok(Self::C1C2C3),
            "ASN1" => Ok(Self::Asn1),
            _ => Err(Error::invalid_param("unsupported SM2 cipher mode")),
        }
    }
}

/// SM2 signature **s** component policy (high-s malleability).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sm2SigPolicy {
    /// Accept any valid `(r, s)` including high-s (0.2 verify default).
    #[default]
    Permissive,
    /// Require low-s (`s <= n/2`); sign path re-rolls until low-s (SM2 is not ECDSA `n-s` malleable).
    LowS,
}

impl Sm2SigPolicy {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "PERMISSIVE" | "LEGACY" => Ok(Self::Permissive),
            "LOW_S" | "LOWS" | "LOW-S" => Ok(Self::LowS),
            _ => Err(Error::invalid_param("unsupported SM2 signature policy")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sm4Mode {
    Ecb,
    Cbc,
    Ctr,
    Gcm,
}

impl Sm4Mode {
    /// Case-insensitive parse (ASCII). Prefer uppercase literals in docs.
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "ECB" => Ok(Self::Ecb),
            "CBC" => Ok(Self::Cbc),
            "CTR" => Ok(Self::Ctr),
            "GCM" => Ok(Self::Gcm),
            _ => Err(Error::invalid_param("unsupported SM4 mode")),
        }
    }

    /// IV / nonce length in bytes (ECB ignores IV).
    pub const fn iv_len(self) -> usize {
        match self {
            Self::Ecb => 0,
            Self::Cbc | Self::Ctr => 16,
            Self::Gcm => 12,
        }
    }
}
