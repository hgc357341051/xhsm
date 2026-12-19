//! Orthogonal signature / wire / cipher mode enumerations (no free-form strings in core).

use crate::error::{Error, Result};

/// Combined signature + wire pair (v1.1+ preferred API).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigWire {
    pub sig: SigEncoding,
    pub wire: WireEncoding,
}

impl SigWire {
    pub const fn new(sig: SigEncoding, wire: WireEncoding) -> Self {
        Self { sig, wire }
    }

    /// Default signature pair: DER + Hex (text/JS-friendly; unchanged in 1.9).
    pub const fn der_hex() -> Self {
        Self::new(SigEncoding::Der, WireEncoding::Hex)
    }

    pub fn from_parts(sig: SigEncoding, wire: WireEncoding) -> Self {
        Self::new(sig, wire)
    }
}

/// Default wire for SM4 / SM2-PKE / SM9 **ciphertext** since 1.9.0 (Binary-first).
/// Signatures keep [`SigWire::der_hex`] (DER×HEX) for text/JSON/JS channels.
pub const DEFAULT_CIPHER_WIRE: WireEncoding = WireEncoding::Binary;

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
    Base64Url,
    /// Raw bytes at the language boundary (PHP zend_string / JS Uint8Array).
    Binary,
}

impl WireEncoding {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "HEX" => Ok(Self::Hex),
            "BASE64" | "B64" => Ok(Self::Base64),
            "BASE64URL" | "B64URL" | "BASE64_URL" => Ok(Self::Base64Url),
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
    /// Accept any valid `(r, s)` including high-s (legacy interop).
    Permissive,
    /// Require low-s (`s <= n/2`); sign path re-rolls until low-s.
    #[default]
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
