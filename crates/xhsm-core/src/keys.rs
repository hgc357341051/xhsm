//! Zeroizing key newtypes. Keys are binary; hex helpers live at the boundary.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec;
use crate::error::{Error, Result};

/// SM2 private key (32 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sm2PrivateKey(Zeroizing<[u8; 32]>);

impl Sm2PrivateKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::invalid_key("SM2 private key must be 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        if arr.iter().all(|&b| b == 0) {
            return Err(Error::invalid_key("SM2 private key must be non-zero"));
        }
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = codec::hex_decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }
}

/// SM2 public key: uncompressed `04 || X || Y` (65 bytes).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sm2PublicKey(Zeroizing<Vec<u8>>);

impl Sm2PublicKey {
    pub fn from_uncompressed(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            65 if bytes[0] == 0x04 => Ok(Self(Zeroizing::new(bytes.to_vec()))),
            64 => {
                let mut v = Vec::with_capacity(65);
                v.push(0x04);
                v.extend_from_slice(bytes);
                Ok(Self(Zeroizing::new(v)))
            }
            33 if bytes[0] == 0x02 || bytes[0] == 0x03 => Err(Error::invalid_key(
                "compressed SM2 public keys are not supported",
            )),
            _ => Err(Error::invalid_key("SM2 public key must be 64 or 65 bytes")),
        }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let lower = hex_str.to_ascii_lowercase();
        // Reject compressed hex early (66 hex chars starting with 02/03).
        if lower.len() == 66 && (lower.starts_with("02") || lower.starts_with("03")) {
            return Err(Error::invalid_key(
                "compressed SM2 public keys are not supported",
            ));
        }
        let bytes = codec::hex_decode(&lower)?;
        Self::from_uncompressed(&bytes)
    }

    /// 65-byte `04||X||Y`.
    pub fn as_uncompressed(&self) -> &[u8] {
        &self.0
    }

    /// 64-byte `X||Y` (no prefix) — SM2-PKE C1 / legacy smcrypto form.
    pub fn as_xy(&self) -> &[u8] {
        &self.0[1..]
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(&self.0)
    }
}

/// SM4 128-bit key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sm4Key(Zeroizing<[u8; 16]>);

impl Sm4Key {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 16 {
            return Err(Error::invalid_key("SM4 key must be 16 bytes"));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = codec::hex_decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}
