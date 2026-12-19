//! Zeroizing key newtypes. Keys are binary; hex helpers live at the boundary.
//!
//! Manual [`Zeroize`] / [`ZeroizeOnDrop`] (no `zeroize` derive — keeps MSRV for
//! toolchains without edition2024).

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec;
use crate::error::{Error, Result};

/// SM2 private key (32 bytes).
pub struct Sm2PrivateKey(Zeroizing<[u8; 32]>);

impl Zeroize for Sm2PrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Sm2PrivateKey {}

impl Drop for Sm2PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Clone for Sm2PrivateKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

/// SM2 curve order n (GB/T 32918.1) — big-endian 32 bytes.
const SM2_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x72, 0x03, 0xDF, 0x6E, 0x21, 0xC6, 0x05, 0x2B, 0x53, 0xBB, 0xF4, 0x09, 0x39, 0xD5, 0x41, 0x23,
];

impl Sm2PrivateKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::invalid_key("SM2 private key must be 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        // Require 0 < sk < n at import (not only at load_sk).
        if arr.iter().all(|&b| b == 0) || arr.as_slice() >= SM2_N.as_slice() {
            return Err(Error::invalid_key("SM2 private key out of range"));
        }
        Ok(Self(Zeroizing::new(arr)))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        codec::hex_encode(self.0.as_ref())
    }
}

/// SM2 public key: uncompressed `04 || X || Y` (65 bytes).
pub struct Sm2PublicKey(Zeroizing<Vec<u8>>);

impl Zeroize for Sm2PublicKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Sm2PublicKey {}

impl Drop for Sm2PublicKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Clone for Sm2PublicKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
}

impl Sm2PublicKey {
    pub fn from_uncompressed(bytes: &[u8]) -> Result<Self> {
        let candidate = match bytes.len() {
            65 if bytes[0] == 0x04 => Self(Zeroizing::new(bytes.to_vec())),
            64 => {
                let mut v = Vec::with_capacity(65);
                v.push(0x04);
                v.extend_from_slice(bytes);
                Self(Zeroizing::new(v))
            }
            33 if bytes[0] == 0x02 || bytes[0] == 0x03 => {
                return Err(Error::invalid_key(
                    "compressed SM2 public keys are not supported",
                ));
            }
            _ => return Err(Error::invalid_key("SM2 public key must be 64 or 65 bytes")),
        };
        // Fail-fast: reject off-curve / malformed points at import (not only at first use).
        assert_on_curve(candidate.as_uncompressed())?;
        Ok(candidate)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let lower = hex_str.to_ascii_lowercase();
        // Reject compressed hex early (66 hex chars starting with 02/03).
        if lower.len() == 66 && (lower.starts_with("02") || lower.starts_with("03")) {
            return Err(Error::invalid_key(
                "compressed SM2 public keys are not supported",
            ));
        }
        let mut bytes = codec::hex_decode(&lower)?;
        let out = Self::from_uncompressed(&bytes);
        bytes.zeroize();
        out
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

/// On-curve check without forcing a single ECC stack.
/// Prefer libsm when `engine-libsm` is on; otherwise RustCrypto SEC1 parse.
fn assert_on_curve(uncompressed: &[u8]) -> Result<()> {
    #[cfg(feature = "engine-libsm")]
    {
        use libsm::sm2::signature::SigCtx;
        let ctx = SigCtx::new();
        ctx.load_pubkey(uncompressed)
            .map_err(|_| Error::invalid_key("invalid SM2 public key"))?;
        Ok(())
    }
    #[cfg(all(feature = "engine-rustcrypto", not(feature = "engine-libsm")))]
    {
        use sm2_rc::PublicKey as RcPublicKey;
        RcPublicKey::from_sec1_bytes(uncompressed)
            .map_err(|_| Error::invalid_key("invalid SM2 public key"))?;
        Ok(())
    }
}

/// SM4 128-bit key.
pub struct Sm4Key(Zeroizing<[u8; 16]>);

impl Zeroize for Sm4Key {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Sm4Key {}

impl Drop for Sm4Key {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Clone for Sm4Key {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl Sm4Key {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 16 {
            return Err(Error::invalid_key("SM4 key must be 16 bytes"));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        Ok(Self(Zeroizing::new(arr)))
    }

    /// Cryptographically random 16-byte SM4 key (`getrandom`).
    pub fn generate() -> Result<Self> {
        let mut buf = [0u8; 16];
        getrandom::getrandom(&mut buf).map_err(|_| Error::internal("SM4 key generation failed"))?;
        let out = Self::from_bytes(&buf);
        buf.zeroize();
        out
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut bytes = codec::hex_decode(hex_str)?;
        let out = Self::from_bytes(&bytes);
        bytes.zeroize();
        out
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}
